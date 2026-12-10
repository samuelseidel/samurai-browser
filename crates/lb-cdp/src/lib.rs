//! Chrome DevTools Protocol (CDP) WebSocket server and fast HTTP `/render`
//! endpoint for Samurai Browser (`samurai serve --port 9222`).
//!
//! Each render request or CDP session executes on its own single-threaded
//! Tokio `current_thread` worker so V8 isolates remain strictly thread-pinned
//! with zero cross-thread locking.

pub mod ws;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use lb_dom::NodeId;
use lb_js::JsValue;
use lb_net::ClientHelloProfile;
use lb_net::fetch::NetContext;
use lb_net::tcpfp::TcpProfile;
use lb_page::{Page, PageOptions};
use lb_persona::Persona;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use url::Url;

/// Server configuration.
#[derive(Clone)]
pub struct ServerConfig {
    pub bind: SocketAddr,
    pub persona: Arc<Persona>,
    pub tls_profile: Arc<ClientHelloProfile>,
    pub tcp_profile: Option<Arc<TcpProfile>>,
    pub default_proxy: Option<Url>,
    pub danger_accept_invalid_certs: bool,
    pub max_concurrency: usize,
}

/// Request body for `POST /render`.
#[derive(Debug, Deserialize)]
pub struct RenderRequest {
    pub url: String,
    #[serde(default = "default_true")]
    pub js: bool,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub wait_ms: u64,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub eval: Option<String>,
    #[serde(default)]
    pub insecure: Option<bool>,
    #[serde(default = "default_true")]
    pub block_trackers: bool,
}

fn default_true() -> bool {
    true
}

fn default_timeout_ms() -> u64 {
    10_000
}

/// Response body for `POST /render`.
#[derive(Debug, Serialize)]
pub struct RenderResponse {
    pub status: u16,
    pub final_url: String,
    pub title: String,
    pub html: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eval_result: Option<String>,
    pub scripts_executed: usize,
    pub fetches_completed: usize,
    pub script_errors: Vec<String>,
    pub elapsed_ms: u64,
}

/// Running CDP + HTTP render server.
pub struct Server {
    listener: TcpListener,
    addr: SocketAddr,
    cfg: Arc<ServerConfig>,
    requests: Arc<AtomicU64>,
    concurrency: Arc<Semaphore>,
}

impl Server {
    pub async fn bind(cfg: ServerConfig) -> std::io::Result<Self> {
        let listener = TcpListener::bind(cfg.bind).await?;
        let addr = listener.local_addr()?;
        let max_c = cfg.max_concurrency.max(1);
        Ok(Self {
            listener,
            addr,
            cfg: Arc::new(cfg),
            requests: Arc::new(AtomicU64::new(0)),
            concurrency: Arc::new(Semaphore::new(max_c)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Accept loop; runs until cancelled.
    pub async fn run(self) -> std::io::Result<()> {
        loop {
            let (stream, _peer) = self.listener.accept().await?;
            let cfg = Arc::clone(&self.cfg);
            let addr = self.addr;
            let requests = Arc::clone(&self.requests);
            let concurrency = Arc::clone(&self.concurrency);
            tokio::spawn(async move {
                if let Err(e) = handle_conn(stream, addr, cfg, requests, concurrency).await {
                    tracing::debug!(error = %e, "connection closed");
                }
            });
        }
    }
}

async fn handle_conn(
    mut stream: TcpStream,
    addr: SocketAddr,
    cfg: Arc<ServerConfig>,
    requests: Arc<AtomicU64>,
    concurrency: Arc<Semaphore>,
) -> std::io::Result<()> {
    let Some(req) = ws::read_http_request(&mut stream).await? else {
        return Ok(());
    };

    if req.is_websocket_upgrade() {
        let key = req.header("sec-websocket-key").unwrap_or("").to_owned();
        ws::accept_websocket(&mut stream, &key).await?;
        handle_cdp_ws(stream, cfg).await?;
        return Ok(());
    }

    let path = req.path.split('?').next().unwrap_or("/");
    match (req.method.as_str(), path) {
        ("GET", "/health") => {
            let family = lb_js::COMPILED_FAMILY.map_or("none", |f| f.as_str());
            let body = json!({
                "status": "ok",
                "browser": "Samurai",
                "version": env!("CARGO_PKG_VERSION"),
                "family": family,
                "js_engine": lb_js::HAS_JS_ENGINE,
                "requests": requests.load(Ordering::Relaxed),
            })
            .to_string();
            ws::write_http_json(&mut stream, 200, "OK", &body).await
        }
        ("GET", "/json/version") => {
            let ws_url = format!("ws://{addr}/devtools/browser/samurai");
            let body = json!({
                "Browser": format!("Samurai/{}", env!("CARGO_PKG_VERSION")),
                "Protocol-Version": "1.3",
                "User-Agent": cfg.persona.user_agent,
                "V8-Version": if lb_js::HAS_JS_ENGINE { "158" } else { "0" },
                "webSocketDebuggerUrl": ws_url,
            })
            .to_string();
            ws::write_http_json(&mut stream, 200, "OK", &body).await
        }
        ("GET", "/json" | "/json/list") => {
            let ws_url = format!("ws://{addr}/devtools/page/main");
            let body = json!([{
                "id": "main",
                "type": "page",
                "title": "about:blank",
                "url": "about:blank",
                "webSocketDebuggerUrl": ws_url,
            }])
            .to_string();
            ws::write_http_json(&mut stream, 200, "OK", &body).await
        }
        ("POST", "/render") => {
            let render_req: RenderRequest = match serde_json::from_slice(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    let body = json!({ "error": format!("invalid JSON: {e}") }).to_string();
                    return ws::write_http_json(&mut stream, 400, "Bad Request", &body).await;
                }
            };
            requests.fetch_add(1, Ordering::Relaxed);
            let _permit = concurrency
                .acquire_owned()
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            match run_render_on_worker(cfg, render_req).await {
                Ok(resp) => {
                    let body = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                    ws::write_http_json(&mut stream, 200, "OK", &body).await
                }
                Err(err) => {
                    let body = json!({ "error": err }).to_string();
                    ws::write_http_json(&mut stream, 502, "Bad Gateway", &body).await
                }
            }
        }
        _ => {
            let body = json!({ "error": "not found" }).to_string();
            ws::write_http_json(&mut stream, 404, "Not Found", &body).await
        }
    }
}

/// Run a single `/render` request on a thread-pinned `current_thread` Tokio
/// runtime so the V8 isolate never crosses OS threads.
async fn run_render_on_worker(
    cfg: Arc<ServerConfig>,
    req: RenderRequest,
) -> Result<RenderResponse, String> {
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let res = (|| -> Result<RenderResponse, String> {
            let url = Url::parse(&req.url).map_err(|e| format!("invalid url: {e}"))?;
            let mut net = NetContext::new(Arc::clone(&cfg.persona), Arc::clone(&cfg.tls_profile))
                .map_err(|e| e.to_string())?;
            net.danger_accept_invalid_certs =
                req.insecure.unwrap_or(cfg.danger_accept_invalid_certs);
            let proxy_str = req.proxy.as_deref();
            if let Some(p) = proxy_str {
                let purl = Url::parse(p).map_err(|e| format!("invalid proxy: {e}"))?;
                net = net.with_proxy(&purl).map_err(|e| e.to_string())?;
            } else if let Some(p) = &cfg.default_proxy {
                net = net.with_proxy(p).map_err(|e| e.to_string())?;
            }
            if let Some(tcp) = &cfg.tcp_profile {
                net = net
                    .with_tcp_profile(Arc::clone(tcp))
                    .map_err(|e| e.to_string())?;
            }

            let opts = PageOptions {
                execute_scripts: req.js,
                wait_after_load: Duration::from_millis(req.wait_ms),
                max_event_loop_time: Duration::from_millis(req.timeout_ms.clamp(500, 60_000)),
                eval_after_load: req.eval,
                block_trackers: req.block_trackers,
                ..PageOptions::default()
            };

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("worker runtime: {e}"))?;

            let page = rt
                .block_on(lb_page::navigate(&mut net, url, opts))
                .map_err(|e| e.to_string())?;

            let eval_result = page.eval_result.map(|r| match r {
                Ok(v) => v.to_display_string(),
                Err(e) => format!("Error: {e}"),
            });

            Ok(RenderResponse {
                status: page.response.status.as_u16(),
                final_url: page.final_url.as_str().to_owned(),
                title: page.document.title(),
                html: if page.document.is_empty() {
                    String::from_utf8_lossy(&page.response.body).into_owned()
                } else {
                    page.document.to_html()
                },
                text: if page.document.is_empty() {
                    String::from_utf8_lossy(&page.response.body).into_owned()
                } else {
                    page.document.to_text()
                },
                eval_result,
                scripts_executed: page.scripts_executed,
                fetches_completed: page.fetches_completed,
                script_errors: page.script_errors,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        })();
        let _ = tx.send(res);
    });
    rx.await
        .map_err(|_| "render worker terminated unexpectedly".to_owned())?
}

// ---- CDP WebSocket session backed by a dedicated thread-pinned `Page` ----

struct CdpCommand {
    id: u64,
    method: String,
    params: Value,
    session_id: Option<String>,
    reply: oneshot::Sender<Vec<String>>,
}

async fn handle_cdp_ws(mut stream: TcpStream, cfg: Arc<ServerConfig>) -> std::io::Result<()> {
    let (tx, mut rx) = mpsc::channel::<CdpCommand>(32);

    // Spawn a thread-pinned worker owning `NetContext` + `Page` for this CDP client.
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let Ok(mut net) = NetContext::new(Arc::clone(&cfg.persona), Arc::clone(&cfg.tls_profile))
        else {
            return;
        };
        net.danger_accept_invalid_certs = cfg.danger_accept_invalid_certs;
        if let Some(p) = &cfg.default_proxy {
            match net.with_proxy(p) {
                Ok(n) => net = n,
                Err(e) => {
                    tracing::warn!(error = %e, "CDP session proxy setup failed");
                    return;
                }
            }
        }
        if let Some(tcp) = &cfg.tcp_profile {
            match net.with_tcp_profile(Arc::clone(tcp)) {
                Ok(n) => net = n,
                Err(e) => {
                    tracing::warn!(error = %e, "CDP session tcp-profile setup failed");
                    return;
                }
            }
        }
        let mut page = Page::blank();
        rt.block_on(async move {
            while let Some(cmd) = rx.recv().await {
                let msgs = execute_cdp_command(&cfg, &mut net, &mut page, &cmd).await;
                let _ = cmd.reply.send(msgs);
            }
        });
    });

    while let Some(text) = ws::read_ws_text(&mut stream).await? {
        let Ok(val) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let Some(id) = val["id"].as_u64() else {
            continue;
        };
        let method = val["method"].as_str().unwrap_or("").to_owned();
        let params = val["params"].clone();
        let session_id = val["sessionId"].as_str().map(ToOwned::to_owned);

        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(CdpCommand {
                id,
                method,
                params,
                session_id,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            break;
        }
        if let Ok(frames) = reply_rx.await {
            for frame in frames {
                ws::write_ws_text(&mut stream, &frame).await?;
            }
        }
    }
    Ok(())
}

async fn execute_cdp_command(
    cfg: &ServerConfig,
    net: &mut NetContext,
    page: &mut Page,
    cmd: &CdpCommand,
) -> Vec<String> {
    let mut events = Vec::new();
    let result: Result<Value, (i64, String)> = match cmd.method.as_str() {
        "Browser.getVersion" => Ok(json!({
            "protocolVersion": "1.3",
            "product": format!("Samurai/{}", env!("CARGO_PKG_VERSION")),
            "revision": env!("CARGO_PKG_VERSION"),
            "userAgent": cfg.persona.user_agent,
            "jsVersion": if lb_js::HAS_JS_ENGINE { "158" } else { "0" },
        })),
        "Browser.close"
        | "Page.enable"
        | "Runtime.enable"
        | "DOM.enable"
        | "Network.enable"
        | "Target.setDiscoverTargets"
        | "Target.setAutoAttach"
        | "Page.setLifecycleEventsEnabled"
        | "Emulation.setDeviceMetricsOverride" => Ok(json!({})),
        "Target.createBrowserContext" => Ok(json!({ "browserContextId": "ctx-1" })),
        "Target.disposeBrowserContext" => Ok(json!({})),
        "Target.getTargets" => Ok(json!({
            "targetInfos": [{
                "targetId": "main",
                "type": "page",
                "title": page.document.borrow().title(),
                "url": page.final_url.as_str(),
                "attached": true,
            }]
        })),
        "Target.createTarget" => Ok(json!({ "targetId": "main" })),
        "Target.attachToTarget" => Ok(json!({ "sessionId": "session-1" })),
        "Target.closeTarget" => Ok(json!({ "success": true })),
        "Page.getFrameTree" => Ok(json!({
            "frameTree": {
                "frame": {
                    "id": "frame-1",
                    "loaderId": "loader-1",
                    "url": page.final_url.as_str(),
                    "securityOrigin": page.final_url.origin().ascii_serialization(),
                    "mimeType": "text/html",
                }
            }
        })),
        "Page.navigate" => {
            let url_str = cmd.params["url"].as_str().unwrap_or("");
            match Url::parse(url_str) {
                Ok(u) => match page.goto(net, u, &PageOptions::default()).await {
                    Ok(()) => {
                        events.push(cdp_event(
                            "Page.loadEventFired",
                            json!({ "timestamp": 0.0 }),
                            cmd.session_id.as_deref(),
                        ));
                        Ok(json!({ "frameId": "frame-1", "loaderId": "loader-1" }))
                    }
                    Err(e) => Err((-32000, e.to_string())),
                },
                Err(e) => Err((-32602, format!("invalid url: {e}"))),
            }
        }
        "Runtime.evaluate" => {
            let expr = cmd.params["expression"].as_str().unwrap_or("");
            match page.evaluate(net, expr, "cdp://evaluate", 0).await {
                Ok(val) => Ok(json!({ "result": js_value_to_remote_object(&val) })),
                Err(e) => Ok(json!({
                    "result": { "type": "undefined" },
                    "exceptionDetails": { "text": e.to_string() },
                })),
            }
        }
        "DOM.getDocument" => {
            let html_id = page.document.borrow().document_element().map_or(0, |n| n.0);
            Ok(json!({
                "root": {
                    "nodeId": 0,
                    "backendNodeId": 0,
                    "nodeType": 9,
                    "nodeName": "#document",
                    "documentURL": page.final_url.as_str(),
                    "childNodeCount": 1,
                    "children": [{
                        "nodeId": html_id,
                        "backendNodeId": html_id,
                        "nodeType": 1,
                        "nodeName": "HTML",
                    }]
                }
            }))
        }
        "DOM.getOuterHTML" => {
            let node_id = cmd.params["nodeId"].as_u64().unwrap_or(0) as u32;
            let doc = page.document.borrow();
            let html = if node_id == 0 {
                doc.to_html()
            } else {
                doc.outer_html(NodeId(node_id))
            };
            Ok(json!({ "outerHTML": html }))
        }
        "DOM.querySelector" => {
            let root = NodeId(cmd.params["nodeId"].as_u64().unwrap_or(0) as u32);
            let sel = cmd.params["selector"].as_str().unwrap_or("");
            match page.document.borrow().query_selector(root, sel) {
                Ok(found) => Ok(json!({ "nodeId": found.map_or(0, |n| n.0) })),
                Err(e) => Err((-32000, e.to_string())),
            }
        }
        "DOM.querySelectorAll" => {
            let root = NodeId(cmd.params["nodeId"].as_u64().unwrap_or(0) as u32);
            let sel = cmd.params["selector"].as_str().unwrap_or("");
            match page.document.borrow().query_selector_all(root, sel) {
                Ok(nodes) => {
                    let ids: Vec<u32> = nodes.into_iter().map(|n| n.0).collect();
                    Ok(json!({ "nodeIds": ids }))
                }
                Err(e) => Err((-32000, e.to_string())),
            }
        }
        other => Err((-32601, format!("method not implemented: {other}"))),
    };

    let mut out = Vec::with_capacity(events.len() + 1);
    let mut resp = match result {
        Ok(res) => json!({ "id": cmd.id, "result": res }),
        Err((code, message)) => {
            json!({ "id": cmd.id, "error": { "code": code, "message": message } })
        }
    };
    if let Some(sid) = &cmd.session_id {
        resp["sessionId"] = json!(sid);
    }
    out.push(resp.to_string());
    out.extend(events);
    out
}

fn cdp_event(method: &str, params: Value, session_id: Option<&str>) -> String {
    let mut ev = json!({ "method": method, "params": params });
    if let Some(sid) = session_id {
        ev["sessionId"] = json!(sid);
    }
    ev.to_string()
}

fn js_value_to_remote_object(val: &JsValue) -> Value {
    match val {
        JsValue::Undefined => json!({ "type": "undefined" }),
        JsValue::Null => json!({ "type": "object", "subtype": "null", "value": null }),
        JsValue::Bool(b) => json!({ "type": "boolean", "value": b }),
        JsValue::Number(n) => json!({ "type": "number", "value": n }),
        JsValue::String(s) => json!({ "type": "string", "value": s }),
        JsValue::Json(j) => {
            let parsed = serde_json::from_str::<Value>(j).unwrap_or_else(|_| json!(j));
            json!({ "type": "object", "value": parsed })
        }
    }
}

#[cfg(all(test, feature = "chrome"))]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn render_endpoint_executes_v8_over_loopback() {
        // Tiny target HTML page with inline JS mutation.
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let body = r#"<!doctype html><html><body><h1 id="t">before</h1><script>document.getElementById('t').textContent='after-v8';</script></body></html>"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let profile = ClientHelloProfile::load(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../profiles/tls/chrome_153_linux.json"
        ))
        .unwrap();
        let srv = Server::bind(ServerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            persona: Arc::new(Persona::default_chrome()),
            tls_profile: Arc::new(profile),
            tcp_profile: None,
            default_proxy: None,
            danger_accept_invalid_certs: true,
            max_concurrency: 4,
        })
        .await
        .unwrap();
        let srv_addr = srv.local_addr();
        tokio::spawn(async move {
            let _ = srv.run().await;
        });

        let payload = json!({
            "url": format!("http://127.0.0.1:{}/", target_addr.port()),
            "js": true,
            "eval": "document.getElementById('t').textContent"
        })
        .to_string();
        let mut client = TcpStream::connect(srv_addr).await.unwrap();
        let http_req = format!(
            "POST /render HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        client.write_all(http_req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        let (_, body) = text.split_once("\r\n\r\n").unwrap();
        let parsed: Value = serde_json::from_str(body).unwrap();
        assert_eq!(parsed["status"], 200);
        assert_eq!(parsed["eval_result"], "after-v8");
        assert!(parsed["html"].as_str().unwrap().contains("after-v8"));
    }
}
