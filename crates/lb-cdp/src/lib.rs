//! Chrome DevTools Protocol (CDP) WebSocket server, fast HTTP `/render`
//! endpoint, and stateful AI-Agent `/sessions/*` REST API (`samurai serve`).
//!
//! Each render request, agent session, or CDP session executes on its own
//! single-threaded Tokio `current_thread` worker so V8 isolates remain strictly
//! thread-pinned with zero cross-thread locking.

pub mod ws;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Method;
use lb_agent::{AgentAction, AgentConfig, SessionCreateOptions, SessionManager};
use lb_ax::SnapshotOptions;
use lb_dom::NodeId;
use lb_js::JsValue;
use lb_net::ClientHelloProfile;
use lb_net::fetch::{NetContext, Request as NetRequest};
use lb_net::tcpfp::TcpProfile;
use lb_page::{CapturedResponse, Page, PageOptions, detect_block_page};
use lb_paint::wireframe::WireframeOptions;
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
    /// Block private/loopback/metadata IP ranges (SSRF protection).
    pub block_private_net: bool,
    pub max_concurrency: usize,
}

/// Request body for zero-V8 `POST /fetch` (BoringSSL + H2/H1 + proxy + locale).
#[derive(Debug, Deserialize)]
pub struct FetchRequest {
    pub url: String,
    #[serde(default = "default_get")]
    pub method: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub cookies: Option<String>,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub insecure: Option<bool>,
    /// Auto-escalate blocked/403 GET fetches to V8 `/render` once and cache earned cookies.
    #[serde(default = "default_true")]
    pub auto_escalate: bool,
}

/// Response body for `POST /fetch`.
#[derive(Debug, Serialize)]
pub struct FetchResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: Vec<(String, String)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cookies: Option<String>,
    pub body: String,
    pub block_detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_type: Option<String>,
    pub elapsed_ms: u64,
}

/// A follow-up HTTP request executed inside a `/render` session's authenticated
/// `NetContext` (reusing cookies, H2 pool, proxy, and locale persona earned
/// during `navigation_url` / initial render).
#[derive(Debug, Deserialize)]
pub struct InPageRequest {
    pub url: String,
    #[serde(default = "default_get")]
    pub method: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

/// Result of a single [`InPageRequest`].
#[derive(Debug, Serialize)]
pub struct InPageResult {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Request body for `POST /render`.
#[derive(Debug, Deserialize)]
pub struct RenderRequest {
    pub url: String,
    #[serde(default = "default_get")]
    pub method: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub cookies: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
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
    #[serde(default = "default_true")]
    pub skip_js_on_block_page: bool,
    #[serde(default)]
    pub wait_for_selector: Option<String>,
    #[serde(default)]
    pub capture_responses: Vec<String>,
    /// Optional warmup page URL visited first to acquire cookies/CSRF before
    /// executing `in_page_requests` (or fetching `url`).
    #[serde(default)]
    pub navigation_url: Option<String>,
    /// Optional follow-up API requests executed in the warmed `NetContext`.
    #[serde(default)]
    pub in_page_requests: Vec<InPageRequest>,
}

fn default_get() -> String {
    "GET".into()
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
    pub headers: Vec<(String, String)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cookies: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eval_result: Option<String>,
    pub scripts_executed: usize,
    pub fetches_completed: usize,
    pub script_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub captured_responses: Vec<CapturedResponse>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub in_page_results: Vec<InPageResult>,
    pub block_detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_type: Option<String>,
    pub elapsed_ms: u64,
}


const CLEARANCE_TTL: Duration = Duration::from_secs(20 * 60);

struct SamuraiMetrics {
    fetch_requests: AtomicU64,
    fetch_ok: AtomicU64,
    fetch_blocked: AtomicU64,
    fetch_escalated: AtomicU64,
    render_requests: AtomicU64,
    render_ok: AtomicU64,
    render_blocked: AtomicU64,
    clearance_hits: AtomicU64,
    persona_rotations: AtomicU64,
    blocks_by_type: std::sync::Mutex<HashMap<String, u64>>,
}

impl SamuraiMetrics {
    fn new() -> Self {
        Self {
            fetch_requests: AtomicU64::new(0),
            fetch_ok: AtomicU64::new(0),
            fetch_blocked: AtomicU64::new(0),
            fetch_escalated: AtomicU64::new(0),
            render_requests: AtomicU64::new(0),
            render_ok: AtomicU64::new(0),
            render_blocked: AtomicU64::new(0),
            clearance_hits: AtomicU64::new(0),
            persona_rotations: AtomicU64::new(0),
            blocks_by_type: std::sync::Mutex::new(HashMap::new()),
        }
    }

    fn record_block(&self, block_type: Option<&str>) {
        let key = block_type.unwrap_or("http_block").to_owned();
        if let Ok(mut m) = self.blocks_by_type.lock() {
            *m.entry(key).or_insert(0) += 1;
        }
    }

    fn render_prometheus(&self, cache_entries: usize) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str(&format!("samurai_fetch_requests_total {}\n", self.fetch_requests.load(Ordering::Relaxed)));
        out.push_str(&format!("samurai_fetch_ok_total {}\n", self.fetch_ok.load(Ordering::Relaxed)));
        out.push_str(&format!("samurai_fetch_blocked_total {}\n", self.fetch_blocked.load(Ordering::Relaxed)));
        out.push_str(&format!("samurai_fetch_escalated_total {}\n", self.fetch_escalated.load(Ordering::Relaxed)));
        out.push_str(&format!("samurai_render_requests_total {}\n", self.render_requests.load(Ordering::Relaxed)));
        out.push_str(&format!("samurai_render_ok_total {}\n", self.render_ok.load(Ordering::Relaxed)));
        out.push_str(&format!("samurai_render_blocked_total {}\n", self.render_blocked.load(Ordering::Relaxed)));
        out.push_str(&format!("samurai_clearance_cache_hits_total {}\n", self.clearance_hits.load(Ordering::Relaxed)));
        out.push_str(&format!("samurai_clearance_cache_entries {}\n", cache_entries));
        out.push_str(&format!("samurai_persona_rotations_total {}\n", self.persona_rotations.load(Ordering::Relaxed)));
        if let Ok(m) = self.blocks_by_type.lock() {
            for (k, v) in m.iter() {
                let esc = k.replace('"', "_");
                out.push_str(&format!("samurai_blocks_by_type{{type=\"{esc}\"}} {v}\n"));
            }
        }
        out
    }
}

struct ServerState {
    metrics: SamuraiMetrics,
    /// (host, proxy_key) -> (cookie_header, stored_at)
    clearance: std::sync::Mutex<HashMap<(String, String), (String, Instant)>>,
    /// Named proxy pool from SAMURAI_PROXY_POOL="tor=socks5h://...,res=http://..."
    proxy_pool: HashMap<String, String>,
    /// Loaded coherent personas for automatic rotation on blocks.
    personas: Vec<Arc<Persona>>,
    /// Per-host active persona index.
    host_persona_idx: std::sync::Mutex<HashMap<String, usize>>,
}

impl ServerState {
    fn new(default_persona: Arc<Persona>) -> Self {
        let mut proxy_pool = HashMap::new();
        if let Ok(raw) = std::env::var("SAMURAI_PROXY_POOL") {
            for entry in raw.split(',') {
                if let Some((k, v)) = entry.trim().split_once('=') {
                    let k = k.trim().to_ascii_lowercase();
                    let v = v.trim().to_owned();
                    if !k.is_empty() && !v.is_empty() {
                        proxy_pool.insert(k, v);
                    }
                }
            }
        }
        let mut personas = vec![Arc::clone(&default_persona)];
        if let Ok(dir) = std::env::var("SAMURAI_PERSONA_DIR") {
            if let Ok(entries) = std::fs::read_dir(dir.trim()) {
                let mut paths: Vec<_> = entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.extension().is_some_and(|x| x == "json"))
                    .collect();
                paths.sort();
                for path in paths {
                    if let Ok(p) = Persona::load(&path) {
                        if p.family == default_persona.family && p.user_agent != default_persona.user_agent {
                            personas.push(Arc::new(p));
                        }
                    }
                }
            }
        }
        Self {
            metrics: SamuraiMetrics::new(),
            clearance: std::sync::Mutex::new(HashMap::new()),
            proxy_pool,
            personas,
            host_persona_idx: std::sync::Mutex::new(HashMap::new()),
        }
    }

    fn resolve_proxy(&self, raw: Option<&str>) -> Option<String> {
        let p = raw?.trim();
        if p.is_empty() {
            return None;
        }
        if let Some(mapped) = self.proxy_pool.get(&p.to_ascii_lowercase()) {
            return Some(mapped.clone());
        }
        Some(p.to_owned())
    }

    fn get_clearance(&self, host: &str, proxy_key: &str) -> Option<String> {
        let mut guard = self.clearance.lock().ok()?;
        let key = (host.to_owned(), proxy_key.to_owned());
        if let Some((cookies, ts)) = guard.get(&key) {
            if ts.elapsed() < CLEARANCE_TTL {
                self.metrics.clearance_hits.fetch_add(1, Ordering::Relaxed);
                return Some(cookies.clone());
            }
            guard.remove(&key);
        }
        None
    }

    fn put_clearance(&self, host: &str, proxy_key: &str, cookies: &str) {
        if cookies.trim().is_empty() {
            return;
        }
        if let Ok(mut guard) = self.clearance.lock() {
            if guard.len() > 10_000 {
                guard.retain(|_, (_, ts)| ts.elapsed() < CLEARANCE_TTL);
            }
            guard.insert((host.to_owned(), proxy_key.to_owned()), (cookies.to_owned(), Instant::now()));
        }
    }

    fn cfg_for_host(&self, base: &Arc<ServerConfig>, host: &str) -> Arc<ServerConfig> {
        if self.personas.len() <= 1 || host.is_empty() {
            return Arc::clone(base);
        }
        let idx = self
            .host_persona_idx
            .lock()
            .ok()
            .and_then(|g| g.get(host).copied())
            .unwrap_or(0)
            % self.personas.len();
        let mut cloned = (**base).clone();
        cloned.persona = Arc::clone(&self.personas[idx]);
        Arc::new(cloned)
    }

    fn rotate_persona(&self, host: &str) {
        if self.personas.len() <= 1 || host.is_empty() {
            return;
        }
        if let Ok(mut g) = self.host_persona_idx.lock() {
            let entry = g.entry(host.to_owned()).or_insert(0);
            *entry = (*entry + 1) % self.personas.len();
            self.metrics.persona_rotations.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn cache_len(&self) -> usize {
        self.clearance.lock().map(|g| g.len()).unwrap_or(0)
    }
}

/// Running CDP + Agent REST + HTTP render server.
pub struct Server {
    listener: TcpListener,
    addr: SocketAddr,
    cfg: Arc<ServerConfig>,
    sessions: Arc<SessionManager>,
    requests: Arc<AtomicU64>,
    concurrency: Arc<Semaphore>,
    state: Arc<ServerState>,
}

impl Server {
    pub async fn bind(cfg: ServerConfig) -> std::io::Result<Self> {
        let listener = TcpListener::bind(cfg.bind).await?;
        let addr = listener.local_addr()?;
        let max_c = cfg.max_concurrency.max(1);
        let sessions = Arc::new(SessionManager::new(AgentConfig {
            persona: Arc::clone(&cfg.persona),
            tls_profile: Arc::clone(&cfg.tls_profile),
            tcp_profile: cfg.tcp_profile.clone(),
            default_proxy: cfg.default_proxy.clone(),
            danger_accept_invalid_certs: cfg.danger_accept_invalid_certs,
            block_private_net: cfg.block_private_net,
            block_trackers: true,
            allowed_domains: Vec::new(),
            denied_domains: Vec::new(),
        }));
        let default_persona = Arc::clone(&cfg.persona);
        Ok(Self {
            listener,
            addr,
            cfg: Arc::new(cfg),
            sessions,
            requests: Arc::new(AtomicU64::new(0)),
            concurrency: Arc::new(Semaphore::new(max_c)),
            state: Arc::new(ServerState::new(default_persona)),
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
            let sessions = Arc::clone(&self.sessions);
            let addr = self.addr;
            let requests = Arc::clone(&self.requests);
            let concurrency = Arc::clone(&self.concurrency);
            let state = Arc::clone(&self.state);
            tokio::spawn(async move {
                if let Err(e) =
                    handle_conn(stream, addr, cfg, sessions, requests, concurrency, state).await
                {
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
    sessions: Arc<SessionManager>,
    requests: Arc<AtomicU64>,
    concurrency: Arc<Semaphore>,
    state: Arc<ServerState>,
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

    let (path, query) = match req.path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (req.path.as_str(), ""),
    };

    // Agent Session REST API (`/sessions` and `/sessions/{id}/...`)
    if path == "/sessions" || path.starts_with("/sessions/") {
        return handle_agent_http(&mut stream, &req.method, path, query, &req.body, &sessions)
            .await;
    }

    match (req.method.as_str(), path) {
        ("GET", "/health") => {
            let family = lb_js::COMPILED_FAMILY.map_or("none", |f| f.as_str());
            let body = json!({
                "status": "ok",
                "browser": "Samurai",
                "version": env!("CARGO_PKG_VERSION"),
                "family": family,
                "js_engine": lb_js::HAS_JS_ENGINE,
                "ssrf_protection": cfg.block_private_net,
                "active_sessions": sessions.active_count(),
                "requests": requests.load(Ordering::Relaxed),
            })
            .to_string();
            ws::write_http_json(&mut stream, 200, "OK", &body).await
        }
        ("GET", "/metrics") => {
            let text = state.metrics.render_prometheus(state.cache_len());
            ws::write_http_bytes(
                &mut stream,
                200,
                "OK",
                "text/plain; version=0.0.4; charset=utf-8",
                text.as_bytes(),
            )
            .await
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
        ("POST", "/fetch") => {
            let mut fetch_req: FetchRequest = match serde_json::from_slice(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    let body = json!({ "error": format!("invalid JSON: {e}") }).to_string();
                    return ws::write_http_json(&mut stream, 400, "Bad Request", &body).await;
                }
            };
            requests.fetch_add(1, Ordering::Relaxed);
            state.metrics.fetch_requests.fetch_add(1, Ordering::Relaxed);
            let _permit = concurrency
                .acquire_owned()
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;

            fetch_req.proxy = state.resolve_proxy(fetch_req.proxy.as_deref());
            let host = Url::parse(&fetch_req.url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_default();
            let proxy_key = fetch_req.proxy.clone().unwrap_or_else(|| "direct".into());
            if fetch_req.cookies.is_none() && !host.is_empty() {
                fetch_req.cookies = state.get_clearance(&host, &proxy_key);
            }

            let can_escalate = fetch_req.auto_escalate
                && lb_js::HAS_JS_ENGINE
                && fetch_req.method.eq_ignore_ascii_case("GET");
            let esc_url = fetch_req.url.clone();
            let esc_headers = fetch_req.headers.clone();
            let esc_proxy = fetch_req.proxy.clone();
            let esc_locale = fetch_req.locale.clone();
            let esc_insecure = fetch_req.insecure;

            let host_cfg = state.cfg_for_host(&cfg, &host);
            match run_raw_fetch(Arc::clone(&host_cfg), fetch_req).await {
                Ok(mut resp) => {
                    let is_blocked = resp.block_detected || matches!(resp.status, 403 | 429 | 503);
                    if is_blocked && can_escalate {
                        state.metrics.fetch_escalated.fetch_add(1, Ordering::Relaxed);
                        let rreq = RenderRequest {
                            url: esc_url,
                            method: "GET".into(),
                            body: None,
                            content_type: None,
                            headers: esc_headers,
                            cookies: None,
                            locale: esc_locale,
                            js: true,
                            proxy: esc_proxy,
                            wait_ms: 2500,
                            timeout_ms: 15_000,
                            eval: None,
                            insecure: esc_insecure,
                            block_trackers: true,
                            skip_js_on_block_page: false,
                            wait_for_selector: None,
                            capture_responses: Vec::new(),
                            navigation_url: None,
                            in_page_requests: Vec::new(),
                        };
                        if let Ok(rresp) = run_render_on_worker(host_cfg, rreq).await {
                            if (200..300).contains(&rresp.status) && !rresp.block_detected {
                                if let Some(ref c) = rresp.cookies {
                                    state.put_clearance(&host, &proxy_key, c);
                                }
                                resp = FetchResponse {
                                    status: rresp.status,
                                    final_url: rresp.final_url,
                                    headers: rresp.headers,
                                    cookies: rresp.cookies,
                                    body: rresp.html,
                                    block_detected: false,
                                    block_type: None,
                                    elapsed_ms: resp.elapsed_ms + rresp.elapsed_ms,
                                };
                            }
                        }
                    }

                    if (200..300).contains(&resp.status) && !resp.block_detected {
                        state.metrics.fetch_ok.fetch_add(1, Ordering::Relaxed);
                        if let Some(ref c) = resp.cookies {
                            state.put_clearance(&host, &proxy_key, c);
                        }
                    } else {
                        state.metrics.fetch_blocked.fetch_add(1, Ordering::Relaxed);
                        state.metrics.record_block(resp.block_type.as_deref());
                        state.rotate_persona(&host);
                    }

                    let body = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                    ws::write_http_json(&mut stream, 200, "OK", &body).await
                }
                Err(err) => {
                    state.metrics.fetch_blocked.fetch_add(1, Ordering::Relaxed);
                    state.metrics.record_block(Some("transport_error"));
                    let body = json!({ "error": err }).to_string();
                    ws::write_http_json(&mut stream, 502, "Bad Gateway", &body).await
                }
            }
        }
        ("POST", "/render") => {
            let mut render_req: RenderRequest = match serde_json::from_slice(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    let body = json!({ "error": format!("invalid JSON: {e}") }).to_string();
                    return ws::write_http_json(&mut stream, 400, "Bad Request", &body).await;
                }
            };
            requests.fetch_add(1, Ordering::Relaxed);
            state.metrics.render_requests.fetch_add(1, Ordering::Relaxed);
            let _permit = concurrency
                .acquire_owned()
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;

            render_req.proxy = state.resolve_proxy(render_req.proxy.as_deref());
            let host = Url::parse(&render_req.url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_default();
            let proxy_key = render_req.proxy.clone().unwrap_or_else(|| "direct".into());
            if render_req.cookies.is_none() && !host.is_empty() {
                render_req.cookies = state.get_clearance(&host, &proxy_key);
            }

            match run_render_on_worker(cfg, render_req).await {
                Ok(resp) => {
                    if (200..300).contains(&resp.status) && !resp.block_detected {
                        state.metrics.render_ok.fetch_add(1, Ordering::Relaxed);
                        if let Some(ref c) = resp.cookies {
                            state.put_clearance(&host, &proxy_key, c);
                        }
                    } else {
                        state.metrics.render_blocked.fetch_add(1, Ordering::Relaxed);
                        state.metrics.record_block(resp.block_type.as_deref());
                    }
                    let body = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                    ws::write_http_json(&mut stream, 200, "OK", &body).await
                }
                Err(err) => {
                    state.metrics.render_blocked.fetch_add(1, Ordering::Relaxed);
                    state.metrics.record_block(Some("render_error"));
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

// ---- Stateful Agent Session REST API ----

#[derive(Deserialize)]
struct GotoBody {
    url: String,
    #[serde(default)]
    wait_ms: u64,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
    #[serde(default = "default_max_chars")]
    max_chars: usize,
}

#[derive(Deserialize)]
struct ActBody {
    #[serde(default)]
    actions: Vec<AgentAction>,
    #[serde(default)]
    action: Option<AgentAction>,
    #[serde(default = "default_max_chars")]
    max_chars: usize,
}

#[derive(Deserialize)]
struct RestoreBody {
    checkpoint_id: String,
    #[serde(default = "default_max_chars")]
    max_chars: usize,
}

fn default_max_chars() -> usize {
    16_000
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then_some(v)
    })
}

async fn handle_agent_http(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    sessions: &SessionManager,
) -> std::io::Result<()> {
    if method == "POST" && path == "/sessions" {
        let opts: SessionCreateOptions = if body.is_empty() {
            SessionCreateOptions::default()
        } else {
            match serde_json::from_slice(body) {
                Ok(o) => o,
                Err(e) => {
                    let msg = json!({ "error": format!("invalid JSON: {e}") }).to_string();
                    return ws::write_http_json(stream, 400, "Bad Request", &msg).await;
                }
            }
        };
        return match sessions.create_session(opts) {
            Ok((id, _)) => {
                let out = json!({ "session_id": id }).to_string();
                ws::write_http_json(stream, 201, "Created", &out).await
            }
            Err(e) => {
                let out = json!({ "error": e }).to_string();
                ws::write_http_json(stream, 500, "Internal Server Error", &out).await
            }
        };
    }

    let rest = path.strip_prefix("/sessions/").unwrap_or("");
    let (sid, sub) = match rest.split_once('/') {
        Some((s, r)) => (s, r),
        None => (rest, ""),
    };

    if method == "DELETE" && sub.is_empty() {
        let closed = sessions.close_session(sid);
        let status = if closed { 200 } else { 404 };
        let reason = if closed { "OK" } else { "Not Found" };
        let out = json!({ "closed": closed, "session_id": sid }).to_string();
        return ws::write_http_json(stream, status, reason, &out).await;
    }

    let Some(sess) = sessions.get(sid) else {
        let out = json!({ "error": format!("unknown session: {sid}") }).to_string();
        return ws::write_http_json(stream, 404, "Not Found", &out).await;
    };

    match (method, sub) {
        ("POST", "goto") => {
            let req: GotoBody = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    let msg = json!({ "error": format!("invalid JSON: {e}") }).to_string();
                    return ws::write_http_json(stream, 400, "Bad Request", &msg).await;
                }
            };
            match sess
                .goto(req.url, req.wait_ms, req.timeout_ms, req.max_chars)
                .await
            {
                Ok(reply) => {
                    let out = serde_json::to_string(&reply).unwrap_or_else(|_| "{}".into());
                    ws::write_http_json(stream, 200, "OK", &out).await
                }
                Err(e) => {
                    let out = json!({ "error": e }).to_string();
                    ws::write_http_json(stream, 502, "Bad Gateway", &out).await
                }
            }
        }
        ("GET", "snapshot") => {
            let mode = query_param(query, "mode").unwrap_or("both");
            let width = query_param(query, "width")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1280);
            let height = query_param(query, "height")
                .and_then(|v| v.parse().ok())
                .unwrap_or(800);
            let som = query_param(query, "som").is_none_or(|v| v != "false");
            let max_chars = query_param(query, "max_chars")
                .and_then(|v| v.parse().ok())
                .unwrap_or(16_000);
            let include_hidden = query_param(query, "include_hidden") == Some("true");
            let include_png = mode == "som_png" || mode == "png";
            let include_html = mode == "html";

            match sess
                .snapshot(
                    include_html,
                    include_png,
                    som,
                    width,
                    height,
                    SnapshotOptions {
                        include_hidden,
                        include_layout: true,
                        max_chars,
                    },
                )
                .await
            {
                Ok(rep) => {
                    if let Some(png) = rep.png_bytes {
                        ws::write_http_bytes(stream, 200, "OK", "image/png", &png).await
                    } else {
                        let out = json!({
                            "url": rep.snapshot.url,
                            "title": rep.snapshot.title,
                            "compact": rep.compact,
                            "markdown": rep.snapshot.markdown,
                            "html": rep.html,
                            "sanitized_hidden_nodes": rep.snapshot.sanitized_hidden_nodes,
                            "needs_human": rep.snapshot.needs_human,
                            "elements": rep.snapshot.elements,
                            "json_ld": rep.snapshot.json_ld,
                        })
                        .to_string();
                        ws::write_http_json(stream, 200, "OK", &out).await
                    }
                }
                Err(e) => {
                    let out = json!({ "error": e }).to_string();
                    ws::write_http_json(stream, 500, "Internal Server Error", &out).await
                }
            }
        }
        ("POST", "act") => {
            let mut req: ActBody = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    let msg = json!({ "error": format!("invalid JSON: {e}") }).to_string();
                    return ws::write_http_json(stream, 400, "Bad Request", &msg).await;
                }
            };
            if let Some(single) = req.action.take() {
                req.actions.push(single);
            }
            match sess.act(req.actions, req.max_chars).await {
                Ok(reply) => {
                    let out = serde_json::to_string(&reply).unwrap_or_else(|_| "{}".into());
                    ws::write_http_json(stream, 200, "OK", &out).await
                }
                Err(e) => {
                    let out = json!({ "error": e }).to_string();
                    ws::write_http_json(stream, 400, "Bad Request", &out).await
                }
            }
        }
        ("POST", "checkpoint") => match sess.checkpoint().await {
            Ok(id) => {
                let out = json!({ "checkpoint_id": id }).to_string();
                ws::write_http_json(stream, 200, "OK", &out).await
            }
            Err(e) => {
                let out = json!({ "error": e }).to_string();
                ws::write_http_json(stream, 500, "Internal Server Error", &out).await
            }
        },
        ("POST", "restore") => {
            let req: RestoreBody = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    let msg = json!({ "error": format!("invalid JSON: {e}") }).to_string();
                    return ws::write_http_json(stream, 400, "Bad Request", &msg).await;
                }
            };
            match sess.restore(req.checkpoint_id, req.max_chars).await {
                Ok(reply) => {
                    let out = serde_json::to_string(&reply).unwrap_or_else(|_| "{}".into());
                    ws::write_http_json(stream, 200, "OK", &out).await
                }
                Err(e) => {
                    let out = json!({ "error": e }).to_string();
                    ws::write_http_json(stream, 404, "Not Found", &out).await
                }
            }
        }
        ("GET", "trace") => match sess.trace().await {
            Ok(entries) => {
                let out = serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into());
                ws::write_http_json(stream, 200, "OK", &out).await
            }
            Err(e) => {
                let out = json!({ "error": e }).to_string();
                ws::write_http_json(stream, 500, "Internal Server Error", &out).await
            }
        },
        _ => {
            let out = json!({ "error": "not found" }).to_string();
            ws::write_http_json(stream, 404, "Not Found", &out).await
        }
    }
}

fn build_request_headers(
    headers: &HashMap<String, String>,
    content_type: Option<&str>,
    cookies: Option<&str>,
) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len() + 2);
    let mut has_ct = false;
    let mut has_cookie = false;
    for (k, v) in headers {
        let kl = k.to_ascii_lowercase();
        if kl == "host" || kl == "content-length" || kl == "connection" {
            continue;
        }
        if kl == "content-type" {
            has_ct = true;
        }
        if kl == "cookie" {
            has_cookie = true;
        }
        out.push((k.clone(), v.clone()));
    }
    if !has_ct
        && let Some(ct) = content_type
        && !ct.trim().is_empty()
    {
        out.push(("Content-Type".into(), ct.to_owned()));
    }
    if !has_cookie
        && let Some(c) = cookies
        && !c.trim().is_empty()
    {
        out.push(("Cookie".into(), c.to_owned()));
    }
    out
}

fn persona_for_locale(base: &Arc<Persona>, locale: Option<&str>) -> Arc<Persona> {
    match locale.map(str::trim).filter(|s| !s.is_empty()) {
        Some(loc) => Arc::new(base.with_locale(loc)),
        None => Arc::clone(base),
    }
}

/// Fast zero-V8 HTTP/TLS fetch (`POST /fetch`): runs directly on Tokio using
/// BoringSSL + H2/H1 + proxy + locale-matched persona with zero V8/DOM overhead.
async fn run_raw_fetch(cfg: Arc<ServerConfig>, req: FetchRequest) -> Result<FetchResponse, String> {
    let t0 = Instant::now();
    let url = Url::parse(&req.url).map_err(|e| format!("invalid url: {e}"))?;
    let persona = persona_for_locale(&cfg.persona, req.locale.as_deref());
    let mut net =
        NetContext::new(persona, Arc::clone(&cfg.tls_profile)).map_err(|e| e.to_string())?;
    net.danger_accept_invalid_certs = req.insecure.unwrap_or(cfg.danger_accept_invalid_certs);
    net.block_private_net = cfg.block_private_net;
    if let Some(p) = req.proxy.as_deref() {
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

    let method = Method::from_bytes(req.method.trim().to_ascii_uppercase().as_bytes())
        .unwrap_or(Method::GET);
    let headers = build_request_headers(
        &req.headers,
        req.content_type.as_deref(),
        req.cookies.as_deref(),
    );
    let body = req.body.map(Bytes::from).unwrap_or_default();
    let net_req = NetRequest {
        method,
        url,
        headers,
        body,
    };
    let timeout = Duration::from_millis(req.timeout_ms.clamp(500, 60_000));
    let resp = tokio::time::timeout(timeout, lb_net::fetch(&mut net, net_req))
        .await
        .map_err(|_| format!("fetch timed out after {} ms", timeout.as_millis()))?
        .map_err(|e| e.to_string())?;

    let status = resp.status.as_u16();
    let body_str = String::from_utf8_lossy(&resp.body).into_owned();
    let block_type = detect_block_page(status, &body_str).map(str::to_owned);
    let cookies = net.cookies.header_for(&resp.final_url);

    Ok(FetchResponse {
        status,
        final_url: resp.final_url.as_str().to_owned(),
        headers: resp.headers,
        cookies,
        body: body_str,
        block_detected: block_type.is_some(),
        block_type,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Run a single `/render` request on a thread-pinned `current_thread` Tokio
/// runtime so the V8 isolate never crosses OS threads.
async fn run_render_on_worker(
    cfg: Arc<ServerConfig>,
    req: RenderRequest,
) -> Result<RenderResponse, String> {
    let outer_timeout = Duration::from_millis(req.timeout_ms.clamp(500, 60_000) + 3_000);
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let res = (|| -> Result<RenderResponse, String> {
            let url = Url::parse(&req.url).map_err(|e| format!("invalid url: {e}"))?;
            let persona = persona_for_locale(&cfg.persona, req.locale.as_deref());
            let mut net = NetContext::new(persona, Arc::clone(&cfg.tls_profile))
                .map_err(|e| e.to_string())?;
            net.danger_accept_invalid_certs =
                req.insecure.unwrap_or(cfg.danger_accept_invalid_certs);
            net.block_private_net = cfg.block_private_net;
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

            let timeout = Duration::from_millis(req.timeout_ms.clamp(500, 60_000));
            let overall_deadline = Instant::now() + timeout;
            let method = Method::from_bytes(req.method.trim().to_ascii_uppercase().as_bytes())
                .unwrap_or(Method::GET);
            let extra_headers = build_request_headers(
                &req.headers,
                req.content_type.as_deref(),
                req.cookies.as_deref(),
            );
            let request_body = req.body.map(Bytes::from).unwrap_or_default();

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("worker runtime: {e}"))?;

            // Optional warmup `navigation_url` to earn cookies/CSRF before main fetch / `in_page_requests`.
            if let Some(nav_raw) = req.navigation_url.as_deref() {
                let nav_url =
                    Url::parse(nav_raw).map_err(|e| format!("invalid navigation_url: {e}"))?;
                let nav_opts = PageOptions {
                    execute_scripts: req.js,
                    wait_after_load: Duration::from_millis(req.wait_ms.min(1000)),
                    max_event_loop_time: overall_deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(5000)),
                    block_trackers: req.block_trackers,
                    skip_js_on_block_page: req.skip_js_on_block_page,
                    ..PageOptions::default()
                };
                let _ = rt.block_on(lb_page::navigate(&mut net, nav_url, nav_opts));
            }

            let rem_budget = overall_deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(500));
            let opts = PageOptions {
                execute_scripts: req.js,
                wait_after_load: Duration::from_millis(req.wait_ms),
                max_event_loop_time: rem_budget,
                eval_after_load: req.eval,
                block_trackers: req.block_trackers,
                skip_js_on_block_page: req.skip_js_on_block_page,
                method,
                request_body,
                extra_headers,
                wait_for_selector: req.wait_for_selector,
                capture_response_patterns: req.capture_responses,
                ..PageOptions::default()
            };

            let page = rt
                .block_on(lb_page::navigate(&mut net, url, opts))
                .map_err(|e| e.to_string())?;

            // Execute optional `in_page_requests` inside the warmed `NetContext`.
            let mut in_page_results = Vec::with_capacity(req.in_page_requests.len());
            for ipr in req.in_page_requests {
                let rem = overall_deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    in_page_results.push(InPageResult {
                        url: ipr.url,
                        final_url: String::new(),
                        status: 0,
                        headers: Vec::new(),
                        body: String::new(),
                        error: Some("render timeout budget exhausted".into()),
                    });
                    continue;
                }
                let parsed = match page.final_url.join(&ipr.url) {
                    Ok(u) => u,
                    Err(e) => {
                        in_page_results.push(InPageResult {
                            url: ipr.url,
                            final_url: String::new(),
                            status: 0,
                            headers: Vec::new(),
                            body: String::new(),
                            error: Some(format!("invalid url: {e}")),
                        });
                        continue;
                    }
                };
                let mut hdrs =
                    build_request_headers(&ipr.headers, ipr.content_type.as_deref(), None);
                if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("referer")) {
                    hdrs.push(("Referer".into(), page.final_url.as_str().to_owned()));
                }
                let m = Method::from_bytes(ipr.method.trim().to_ascii_uppercase().as_bytes())
                    .unwrap_or(Method::GET);
                let sub_req = NetRequest {
                    method: m,
                    url: parsed,
                    headers: hdrs,
                    body: ipr.body.map(Bytes::from).unwrap_or_default(),
                };
                match rt.block_on(async {
                    tokio::time::timeout(rem, lb_net::fetch(&mut net, sub_req)).await
                }) {
                    Ok(Ok(r)) => in_page_results.push(InPageResult {
                        url: ipr.url,
                        final_url: r.final_url.as_str().to_owned(),
                        status: r.status.as_u16(),
                        headers: r.headers,
                        body: String::from_utf8_lossy(&r.body).into_owned(),
                        error: None,
                    }),
                    Ok(Err(e)) => in_page_results.push(InPageResult {
                        url: ipr.url,
                        final_url: String::new(),
                        status: 0,
                        headers: Vec::new(),
                        body: String::new(),
                        error: Some(e.to_string()),
                    }),
                    Err(_) => in_page_results.push(InPageResult {
                        url: ipr.url,
                        final_url: String::new(),
                        status: 0,
                        headers: Vec::new(),
                        body: String::new(),
                        error: Some("in-page request timed out".into()),
                    }),
                }
            }

            let eval_result = page.eval_result.map(|r| match r {
                Ok(v) => v.to_display_string(),
                Err(e) => format!("Error: {e}"),
            });
            let html = if page.document.is_empty() {
                String::from_utf8_lossy(&page.response.body).into_owned()
            } else {
                page.document.to_html()
            };
            let text = if page.document.is_empty() {
                String::from_utf8_lossy(&page.response.body).into_owned()
            } else {
                page.document.to_text()
            };
            let cookies = net.cookies.header_for(&page.final_url);
            let block_type = page.block_type.map(str::to_owned);

            Ok(RenderResponse {
                status: page.response.status.as_u16(),
                final_url: page.final_url.as_str().to_owned(),
                title: page.document.title(),
                html,
                text,
                headers: page.response.headers,
                cookies,
                eval_result,
                scripts_executed: page.scripts_executed,
                fetches_completed: page.fetches_completed,
                script_errors: page.script_errors,
                captured_responses: page.captured_responses,
                in_page_results,
                block_detected: block_type.is_some(),
                block_type,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        })();
        let _ = tx.send(res);
    });
    match tokio::time::timeout(outer_timeout, rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err("render worker terminated unexpectedly".to_owned()),
        Err(_) => Err(format!(
            "render timed out after {} ms",
            outer_timeout.as_millis()
        )),
    }
}

// ---- CDP WebSocket session backed by multi-target thread-pinned `Page`s ----

struct CdpCommand {
    id: u64,
    method: String,
    params: Value,
    session_id: Option<String>,
    reply: oneshot::Sender<Vec<String>>,
}

struct CdpState {
    targets: HashMap<String, Page>,
    sessions: HashMap<String, String>,
    next_target: u64,
    next_session: u64,
    next_ctx: u64,
}

impl CdpState {
    fn new() -> Self {
        let mut targets = HashMap::new();
        targets.insert("main".into(), Page::blank());
        Self {
            targets,
            sessions: HashMap::new(),
            next_target: 1,
            next_session: 1,
            next_ctx: 1,
        }
    }

    fn page_for_mut(&mut self, session_id: Option<&str>) -> &mut Page {
        let tid = session_id
            .and_then(|s| self.sessions.get(s))
            .cloned()
            .unwrap_or_else(|| "main".into());
        self.targets.entry(tid).or_insert_with(Page::blank)
    }
}

async fn handle_cdp_ws(mut stream: TcpStream, cfg: Arc<ServerConfig>) -> std::io::Result<()> {
    let (tx, mut rx) = mpsc::channel::<CdpCommand>(32);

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
        net.block_private_net = cfg.block_private_net;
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
        let mut state = CdpState::new();
        rt.block_on(async move {
            while let Some(cmd) = rx.recv().await {
                let msgs = execute_cdp_command(&mut net, &mut state, &cmd).await;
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
    net: &mut NetContext,
    state: &mut CdpState,
    cmd: &CdpCommand,
) -> Vec<String> {
    let mut events = Vec::new();
    let sid_opt = cmd.session_id.as_deref();

    let result: Result<Value, (i64, String)> = match cmd.method.as_str() {
        "Browser.getVersion" => Ok(json!({
            "protocolVersion": "1.3",
            "product": format!("Samurai/{}", env!("CARGO_PKG_VERSION")),
            "revision": env!("CARGO_PKG_VERSION"),
            "userAgent": net.persona.user_agent,
            "jsVersion": if lb_js::HAS_JS_ENGINE { "158" } else { "0" },
        })),
        "Browser.close"
        | "Browser.setDownloadBehavior"
        | "Page.enable"
        | "Page.disable"
        | "Page.setLifecycleEventsEnabled"
        | "Page.setBypassCSP"
        | "Page.bringToFront"
        | "Runtime.enable"
        | "Runtime.disable"
        | "Runtime.runIfWaitingForDebugger"
        | "Runtime.releaseObject"
        | "Runtime.addBinding"
        | "DOM.enable"
        | "DOM.disable"
        | "Network.enable"
        | "Network.disable"
        | "Network.setExtraHTTPHeaders"
        | "Network.setCacheDisabled"
        | "Fetch.enable"
        | "Fetch.disable"
        | "Accessibility.enable"
        | "Accessibility.disable"
        | "Log.enable"
        | "Log.disable"
        | "Security.enable"
        | "Security.setIgnoreCertificateErrors"
        | "Target.setDiscoverTargets"
        | "Target.setAutoAttach"
        | "Emulation.setFocusEmulationEnabled"
        | "Emulation.setEmulatedMedia"
        | "Emulation.setScriptExecutionDisabled" => Ok(json!({})),

        // ---- Multi-context & multi-target management ----
        "Target.createBrowserContext" => {
            let id = format!("ctx-{}", state.next_ctx);
            state.next_ctx += 1;
            Ok(json!({ "browserContextId": id }))
        }
        "Target.disposeBrowserContext" => Ok(json!({})),
        "Target.getTargets" => {
            let infos: Vec<Value> = state
                .targets
                .iter()
                .map(|(tid, p)| {
                    json!({
                        "targetId": tid,
                        "type": "page",
                        "title": p.document.borrow().title(),
                        "url": p.final_url.as_str(),
                        "attached": state.sessions.values().any(|v| v == tid),
                    })
                })
                .collect();
            Ok(json!({ "targetInfos": infos }))
        }
        "Target.createTarget" => {
            let tid = format!("target-{}", state.next_target);
            state.next_target += 1;
            let mut page = Page::blank();
            if let Some(u) = cmd.params["url"].as_str()
                && u != "about:blank"
                && !u.is_empty()
                && let Ok(parsed) = Url::parse(u)
            {
                let _ = page.goto(net, parsed, &PageOptions::default()).await;
            }
            state.targets.insert(tid.clone(), page);
            Ok(json!({ "targetId": tid }))
        }
        "Target.attachToTarget" => {
            let tid = cmd.params["targetId"].as_str().unwrap_or("main").to_owned();
            state.targets.entry(tid.clone()).or_insert_with(Page::blank);
            let sid = format!("session-{}", state.next_session);
            state.next_session += 1;
            state.sessions.insert(sid.clone(), tid.clone());
            events.push(cdp_event(
                "Target.attachedToTarget",
                json!({
                    "sessionId": sid,
                    "targetInfo": {
                        "targetId": tid,
                        "type": "page",
                        "attached": true,
                    },
                    "waitingForDebugger": false,
                }),
                None,
            ));
            Ok(json!({ "sessionId": sid }))
        }
        "Target.closeTarget" => {
            let tid = cmd.params["targetId"].as_str().unwrap_or("");
            let removed = state.targets.remove(tid).is_some();
            state.sessions.retain(|_, v| v != tid);
            Ok(json!({ "success": removed }))
        }

        // ---- Page domain ----
        "Page.getFrameTree" => {
            let page = state.page_for_mut(sid_opt);
            Ok(json!({
                "frameTree": {
                    "frame": {
                        "id": "frame-1",
                        "loaderId": "loader-1",
                        "url": page.final_url.as_str(),
                        "securityOrigin": page.final_url.origin().ascii_serialization(),
                        "mimeType": "text/html",
                    }
                }
            }))
        }
        "Page.getLayoutMetrics" => {
            let scr = &net.persona.screen;
            Ok(json!({
                "layoutViewport": { "pageX": 0, "pageY": 0, "clientWidth": scr.inner_width, "clientHeight": scr.inner_height },
                "visualViewport": { "offsetX": 0, "offsetY": 0, "pageX": 0, "pageY": 0, "clientWidth": scr.inner_width, "clientHeight": scr.inner_height, "scale": 1, "zoom": 1 },
                "contentSize": { "x": 0, "y": 0, "width": scr.inner_width, "height": scr.inner_height },
            }))
        }
        "Page.addScriptToEvaluateOnNewDocument" => {
            let src = cmd.params["source"].as_str().unwrap_or("").to_owned();
            let page = state.page_for_mut(sid_opt);
            page.add_init_script(src);
            Ok(json!({ "identifier": "init-1" }))
        }
        "Page.createIsolatedWorld" => Ok(json!({ "executionContextId": 1 })),
        "Page.setDocumentContent" | "Page.setContent" => {
            let html = cmd.params["html"].as_str().unwrap_or("");
            let page = state.page_for_mut(sid_opt);
            let url = page.final_url.clone();
            match page
                .set_content(net, url, html, &PageOptions::default())
                .await
            {
                Ok(()) => Ok(json!({})),
                Err(e) => Err((-32000, e.to_string())),
            }
        }
        "Page.navigate" => {
            let url_str = cmd.params["url"].as_str().unwrap_or("");
            let page = state.page_for_mut(sid_opt);
            match Url::parse(url_str) {
                Ok(u) => match page.goto(net, u, &PageOptions::default()).await {
                    Ok(()) => {
                        events.push(cdp_event(
                            "Page.domContentEventFired",
                            json!({ "timestamp": 0.0 }),
                            sid_opt,
                        ));
                        events.push(cdp_event(
                            "Page.loadEventFired",
                            json!({ "timestamp": 0.0 }),
                            sid_opt,
                        ));
                        Ok(json!({ "frameId": "frame-1", "loaderId": "loader-1" }))
                    }
                    Err(e) => Err((-32000, e.to_string())),
                },
                Err(e) => Err((-32602, format!("invalid url: {e}"))),
            }
        }
        "Page.reload" => {
            let page = state.page_for_mut(sid_opt);
            let url = page.final_url.clone();
            match page.goto(net, url, &PageOptions::default()).await {
                Ok(()) => {
                    events.push(cdp_event(
                        "Page.loadEventFired",
                        json!({ "timestamp": 0.0 }),
                        sid_opt,
                    ));
                    Ok(json!({}))
                }
                Err(e) => Err((-32000, e.to_string())),
            }
        }
        "Page.captureScreenshot" => {
            let set_of_marks = cmd.params["setOfMarks"].as_bool().unwrap_or(false);
            let page = state.page_for_mut(sid_opt);
            let wf_opts = WireframeOptions {
                width: net.persona.screen.inner_width.clamp(320, 1920),
                height: net.persona.screen.inner_height.clamp(240, 1440),
                set_of_marks,
            };
            match page.capture_wireframe_png(&net.persona, &SnapshotOptions::default(), &wf_opts) {
                Ok((png, _)) => Ok(json!({ "data": ws::base64_encode(&png) })),
                Err(e) => Err((-32000, e)),
            }
        }

        // ---- Input domain (mouse, keyboard, text insertion) ----
        "Input.dispatchMouseEvent" => {
            let kind = cmd.params["type"].as_str().unwrap_or("");
            if kind == "mouseReleased" {
                let x = cmd.params["x"].as_f64().unwrap_or(0.0) as f32;
                let y = cmd.params["y"].as_f64().unwrap_or(0.0) as f32;
                let page = state.page_for_mut(sid_opt);
                let _ = page.click_at(net, x, y, &PageOptions::default()).await;
            }
            Ok(json!({}))
        }
        "Input.dispatchKeyEvent" => {
            let kind = cmd.params["type"].as_str().unwrap_or("");
            if kind == "keyDown" || kind == "rawKeyDown" {
                let key = cmd.params["key"].as_str().unwrap_or("");
                if !key.is_empty() {
                    let page = state.page_for_mut(sid_opt);
                    let _ = page.press_key(net, key, &PageOptions::default()).await;
                }
            }
            Ok(json!({}))
        }
        "Input.insertText" => {
            let text = cmd.params["text"].as_str().unwrap_or("");
            let page = state.page_for_mut(sid_opt);
            let js = format!(
                "(() => {{ const el = document.activeElement; if (el && 'value' in el) {{ el.value = (el.value || '') + {}; el.dispatchEvent(new InputEvent('input', {{ bubbles: true }})); el.dispatchEvent(new Event('change', {{ bubbles: true }})); }} }})()",
                json!(text)
            );
            let _ = page.evaluate(net, &js, "cdp://insertText", 0).await;
            Ok(json!({}))
        }

        // ---- Accessibility domain (backed directly by lb-ax) ----
        "Accessibility.getFullAXTree" | "Accessibility.queryAXTree" => {
            let page = state.page_for_mut(sid_opt);
            let snap = page.snapshot(&net.persona, &SnapshotOptions::default());
            Ok(json!({ "nodes": snap.to_cdp_ax_nodes() }))
        }

        // ---- Runtime domain ----
        "Runtime.evaluate" => {
            let expr = cmd.params["expression"].as_str().unwrap_or("");
            let page = state.page_for_mut(sid_opt);
            match page.evaluate(net, expr, "cdp://evaluate", 0).await {
                Ok(val) => Ok(json!({ "result": js_value_to_remote_object(&val) })),
                Err(e) => Ok(json!({
                    "result": { "type": "undefined" },
                    "exceptionDetails": { "text": e.to_string() },
                })),
            }
        }
        "Runtime.callFunctionOn" => {
            let decl = cmd.params["functionDeclaration"]
                .as_str()
                .unwrap_or("function(){}");
            let args_json: Vec<String> = cmd.params["arguments"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|a| {
                            a.get("value")
                                .map_or_else(|| "undefined".into(), Value::to_string)
                        })
                        .collect()
                })
                .unwrap_or_default();
            let expr = format!("({decl}).apply(globalThis, [{}])", args_json.join(", "));
            let page = state.page_for_mut(sid_opt);
            match page.evaluate(net, &expr, "cdp://callFunctionOn", 0).await {
                Ok(val) => Ok(json!({ "result": js_value_to_remote_object(&val) })),
                Err(e) => Ok(json!({
                    "result": { "type": "undefined" },
                    "exceptionDetails": { "text": e.to_string() },
                })),
            }
        }
        "Runtime.getProperties" => Ok(json!({ "result": [] })),

        // ---- Network domain (cookies) ----
        "Network.getCookies" => {
            let page = state.page_for_mut(sid_opt);
            let url = page.final_url.clone();
            let domain = url.host_str().unwrap_or("").to_owned();
            let mut cookies = Vec::new();
            if let Some(hdr) = net.cookies.header_for(&url) {
                for pair in hdr.split(';') {
                    if let Some((k, v)) = pair.trim().split_once('=') {
                        cookies.push(json!({
                            "name": k.trim(),
                            "value": v.trim(),
                            "domain": domain,
                            "path": "/",
                            "secure": url.scheme() == "https",
                            "httpOnly": false,
                        }));
                    }
                }
            }
            Ok(json!({ "cookies": cookies }))
        }
        "Network.setCookies" => {
            if let Some(arr) = cmd.params["cookies"].as_array() {
                for c in arr {
                    let name = c["name"].as_str().unwrap_or("");
                    let value = c["value"].as_str().unwrap_or("");
                    let url_str = c["url"].as_str().map(ToOwned::to_owned).or_else(|| {
                        c["domain"]
                            .as_str()
                            .map(|d| format!("https://{}/", d.trim_start_matches('.')))
                    });
                    if !name.is_empty()
                        && let Some(u_str) = url_str
                        && let Ok(u) = Url::parse(&u_str)
                    {
                        net.cookies
                            .store_response(&u, &[format!("{name}={value}; Path=/")]);
                    }
                }
            }
            Ok(json!({}))
        }
        "Network.clearBrowserCookies" => {
            net.cookies = lb_net::cookies::CookieJar::new();
            Ok(json!({}))
        }

        // ---- Emulation domain (mutates cloned Arc<Persona>) ----
        "Emulation.setDeviceMetricsOverride" => {
            let mut p = (*net.persona).clone();
            if let Some(w) = cmd.params["width"].as_u64() {
                p.screen.inner_width = w as u32;
                p.screen.width = p.screen.width.max(w as u32);
                p.screen.avail_width = p.screen.width;
            }
            if let Some(h) = cmd.params["height"].as_u64() {
                p.screen.inner_height = h as u32;
                p.screen.height = p.screen.height.max(h as u32);
                p.screen.avail_height = p.screen.height;
            }
            if let Some(dpr) = cmd.params["deviceScaleFactor"].as_f64()
                && dpr > 0.0
            {
                p.screen.device_pixel_ratio = dpr;
            }
            net.persona = Arc::new(p);
            Ok(json!({}))
        }
        "Emulation.setUserAgentOverride" => {
            let mut p = (*net.persona).clone();
            if let Some(ua) = cmd.params["userAgent"].as_str()
                && !ua.is_empty()
            {
                p.user_agent = ua.to_owned();
            }
            if let Some(lang) = cmd.params["acceptLanguage"].as_str()
                && !lang.is_empty()
            {
                p.accept_language = lang.to_owned();
            }
            net.persona = Arc::new(p);
            Ok(json!({}))
        }
        "Emulation.setTimezoneOverride" => {
            if let Some(tz) = cmd.params["timezoneId"].as_str()
                && !tz.is_empty()
            {
                let mut p = (*net.persona).clone();
                p.locale.timezone = tz.to_owned();
                net.persona = Arc::new(p);
            }
            Ok(json!({}))
        }
        "Emulation.setLocaleOverride" => {
            if let Some(loc) = cmd.params["locale"].as_str()
                && !loc.is_empty()
            {
                let mut p = (*net.persona).clone();
                p.locale.language = loc.to_owned();
                p.locale.languages = vec![loc.to_owned()];
                net.persona = Arc::new(p);
            }
            Ok(json!({}))
        }

        // ---- DOM domain ----
        "DOM.getDocument" => {
            let page = state.page_for_mut(sid_opt);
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
            let page = state.page_for_mut(sid_opt);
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
            let page = state.page_for_mut(sid_opt);
            match page.document.borrow().query_selector(root, sel) {
                Ok(found) => Ok(json!({ "nodeId": found.map_or(0, |n| n.0) })),
                Err(e) => Err((-32000, e.to_string())),
            }
        }
        "DOM.querySelectorAll" => {
            let root = NodeId(cmd.params["nodeId"].as_u64().unwrap_or(0) as u32);
            let sel = cmd.params["selector"].as_str().unwrap_or("");
            let page = state.page_for_mut(sid_opt);
            match page.document.borrow().query_selector_all(root, sel) {
                Ok(nodes) => {
                    let ids: Vec<u32> = nodes.into_iter().map(|n| n.0).collect();
                    Ok(json!({ "nodeIds": ids }))
                }
                Err(e) => Err((-32000, e.to_string())),
            }
        }
        "DOM.getBoxModel" => {
            let node_id = NodeId(cmd.params["nodeId"].as_u64().unwrap_or(0) as u32);
            let page = state.page_for_mut(sid_opt);
            let r = page.box_of(&net.persona, node_id);
            let quad = vec![
                r.x,
                r.y,
                r.x + r.width,
                r.y,
                r.x + r.width,
                r.y + r.height,
                r.x,
                r.y + r.height,
            ];
            Ok(json!({
                "model": {
                    "content": quad,
                    "padding": quad,
                    "border": quad,
                    "margin": quad,
                    "width": r.width.round() as i32,
                    "height": r.height.round() as i32,
                }
            }))
        }
        "DOM.focus" => Ok(json!({})),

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

    async fn http_call(addr: SocketAddr, method: &str, path: &str, body: &str) -> (u16, Vec<u8>) {
        let mut client = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&raw[..sep]);
        let code: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, raw[sep + 4..].to_vec())
    }

    #[tokio::test]
    async fn render_and_agent_session_rest_api_work_over_loopback() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = target.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let body = r#"<!doctype html><html><head><title>Portal</title></head><body><h1 id="t">before</h1><button id="b" onclick="document.getElementById('t').textContent='clicked'">Click Me</button><script>document.getElementById('t').textContent='after-v8';</script></body></html>"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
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
            block_private_net: false,
            max_concurrency: 4,
        })
        .await
        .unwrap();
        let srv_addr = srv.local_addr();
        tokio::spawn(async move {
            let _ = srv.run().await;
        });

        // 1. Fast stateless POST /render
        let payload = json!({
            "url": format!("http://127.0.0.1:{}/", target_addr.port()),
            "js": true,
            "eval": "document.getElementById('t').textContent"
        })
        .to_string();
        let (code, body) = http_call(srv_addr, "POST", "/render", &payload).await;
        assert_eq!(code, 200);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["eval_result"], "after-v8");

        // 2. Stateful Agent REST API: POST /sessions -> goto -> act -> som_png -> DELETE
        let (code, body) = http_call(srv_addr, "POST", "/sessions", "{}").await;
        assert_eq!(code, 201);
        let sid = serde_json::from_slice::<Value>(&body).unwrap()["session_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let goto_body =
            json!({ "url": format!("http://127.0.0.1:{}/", target_addr.port()) }).to_string();
        let (code, body) = http_call(
            srv_addr,
            "POST",
            &format!("/sessions/{sid}/goto"),
            &goto_body,
        )
        .await;
        assert_eq!(code, 200);
        let step: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(step["title"], "Portal");
        assert!(step["compact"].as_str().unwrap().contains("@e1 button"));

        let act_body = json!({
            "actions": [
                { "type": "click", "ref": "@e1" },
                { "type": "eval", "expression": "document.getElementById('t').textContent" }
            ]
        })
        .to_string();
        let (code, body) =
            http_call(srv_addr, "POST", &format!("/sessions/{sid}/act"), &act_body).await;
        assert_eq!(code, 200);
        let act_res: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(act_res["eval_result"], "clicked");

        let (code, png) = http_call(
            srv_addr,
            "GET",
            &format!("/sessions/{sid}/snapshot?mode=som_png&width=640&height=400"),
            "",
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");

        let (code, _) = http_call(srv_addr, "DELETE", &format!("/sessions/{sid}"), "").await;
        assert_eq!(code, 200);
    }

    #[tokio::test]
    async fn playwright_cdp_domains_work_over_websocket() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = target.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let body = r#"<!doctype html><html><head><title>CDP App</title></head><body><button id="btn" style="width:120px;height:40px" onclick="window.__hit=true">Go</button></body></html>"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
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
            block_private_net: false,
            max_concurrency: 4,
        })
        .await
        .unwrap();
        let srv_addr = srv.local_addr();
        tokio::spawn(async move {
            let _ = srv.run().await;
        });

        let mut sock = TcpStream::connect(srv_addr).await.unwrap();
        let hs = "GET /devtools/browser/samurai HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        sock.write_all(hs.as_bytes()).await.unwrap();
        let mut hbuf = Vec::new();
        let mut b = [0u8; 1];
        while !hbuf.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut b).await.unwrap();
            hbuf.push(b[0]);
        }

        async fn send_cdp(sock: &mut TcpStream, msg: &Value) -> Value {
            let data = msg.to_string().into_bytes();
            let mask = [0x11u8, 0x22, 0x33, 0x44];
            let mut frame = vec![0x81];
            if data.len() < 126 {
                frame.push(0x80 | data.len() as u8);
            } else {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
            }
            frame.extend_from_slice(&mask);
            for (i, byte) in data.iter().enumerate() {
                frame.push(byte ^ mask[i % 4]);
            }
            sock.write_all(&frame).await.unwrap();
            let want_id = msg["id"].as_u64().unwrap();
            loop {
                let mut head = [0u8; 2];
                sock.read_exact(&mut head).await.unwrap();
                let mut len = u64::from(head[1] & 0x7f);
                if len == 126 {
                    let mut ext = [0u8; 2];
                    sock.read_exact(&mut ext).await.unwrap();
                    len = u64::from(u16::from_be_bytes(ext));
                } else if len == 127 {
                    let mut ext = [0u8; 8];
                    sock.read_exact(&mut ext).await.unwrap();
                    len = u64::from_be_bytes(ext);
                }
                let mut payload = vec![0u8; len as usize];
                sock.read_exact(&mut payload).await.unwrap();
                let v: Value = serde_json::from_slice(&payload).unwrap();
                if v["id"].as_u64() == Some(want_id) {
                    return v;
                }
            }
        }

        let created = send_cdp(
            &mut sock,
            &json!({"id":1,"method":"Target.createTarget","params":{"url":"about:blank"}}),
        )
        .await;
        let tid = created["result"]["targetId"].as_str().unwrap().to_owned();
        let attached = send_cdp(
            &mut sock,
            &json!({"id":2,"method":"Target.attachToTarget","params":{"targetId":tid}}),
        )
        .await;
        let sid = attached["result"]["sessionId"].as_str().unwrap().to_owned();

        let _ = send_cdp(
            &mut sock,
            &json!({"id":3,"sessionId":sid,"method":"Page.navigate","params":{"url":format!("http://127.0.0.1:{}/", target_addr.port())}}),
        )
        .await;

        let ax = send_cdp(
            &mut sock,
            &json!({"id":4,"sessionId":sid,"method":"Accessibility.getFullAXTree","params":{}}),
        )
        .await;
        assert!(ax["result"]["nodes"].as_array().unwrap().len() >= 2);

        let shot = send_cdp(
            &mut sock,
            &json!({"id":5,"sessionId":sid,"method":"Page.captureScreenshot","params":{"setOfMarks":true}}),
        )
        .await;
        assert!(
            shot["result"]["data"]
                .as_str()
                .unwrap()
                .starts_with("iVBOR")
        );

        let _ = send_cdp(
            &mut sock,
            &json!({"id":6,"sessionId":sid,"method":"Input.dispatchMouseEvent","params":{"type":"mouseReleased","x":20,"y":15}}),
        )
        .await;

        let ev = send_cdp(
            &mut sock,
            &json!({"id":7,"sessionId":sid,"method":"Runtime.callFunctionOn","params":{"functionDeclaration":"function(x){ return Boolean(window.__hit) && x === 42; }","arguments":[{"value":42}]}}),
        )
        .await;
        assert_eq!(ev["result"]["result"]["value"], true);
    }

    #[cfg(feature = "chrome")]
    #[tokio::test]
    async fn fetch_render_capture_in_page_and_watchdog_work() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = target.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("");
                    let body_part = req.split("\r\n\r\n").nth(1).unwrap_or("");
                    let (status, ct, extra, body) = if first_line.starts_with("POST /api/search") {
                        let has_locale =
                            req.to_ascii_lowercase().contains("accept-language: de-at");
                        let has_cookie = req.contains("sid=abc123");
                        (
                            "200 OK",
                            "application/json",
                            "",
                            json!({
                                "ok": true,
                                "locale_ok": has_locale,
                                "cookie_ok": has_cookie,
                                "echo": body_part,
                            })
                            .to_string(),
                        )
                    } else if first_line.starts_with("GET /warmup") {
                        (
                            "200 OK",
                            "text/html; charset=utf-8",
                            "Set-Cookie: sid=abc123; Path=/\r\n",
                            "<!doctype html><html><body><p>warmed</p></body></html>".to_owned(),
                        )
                    } else if first_line.starts_with("GET /spa") {
                        (
                            "200 OK",
                            "text/html; charset=utf-8",
                            "",
                            r#"<!doctype html><html><body><div id="app">loading</div>
                            <script type="module">
                              import noop from "./missing.js";
                              fetch("/api/listings").then(r => r.json()).then(d => {
                                const el = document.createElement("div");
                                el.className = "listing-card";
                                el.textContent = d.items[0] + ":" + (typeof ReadableStream) + ":" + (typeof customElements) + ":" + (typeof FileReader);
                                document.getElementById("app").appendChild(el);
                              });
                            </script></body></html>"#
                                .to_owned(),
                        )
                    } else if first_line.starts_with("GET /api/listings") {
                        (
                            "200 OK",
                            "application/json",
                            "",
                            r#"{"items":["Flat-101"]}"#.to_owned(),
                        )
                    } else if first_line.starts_with("GET /hang") {
                        (
                            "200 OK",
                            "text/html; charset=utf-8",
                            "",
                            "<!doctype html><html><body><p>before</p><script>while(true){}</script></body></html>".to_owned(),
                        )
                    } else {
                        ("404 Not Found", "text/plain", "", "missing".to_owned())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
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
            block_private_net: false,
            max_concurrency: 4,
        })
        .await
        .unwrap();
        let srv_addr = srv.local_addr();
        tokio::spawn(async move {
            let _ = srv.run().await;
        });

        async fn post_json(addr: SocketAddr, path: &str, payload: &Value) -> Value {
            let body_str = payload.to_string();
            let mut s = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                body_str.len()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            let text = String::from_utf8_lossy(&out);
            let json_part = text.split("\r\n\r\n").nth(1).unwrap_or("{}");
            serde_json::from_str(json_part).unwrap()
        }

        // 1. Zero-V8 POST /fetch with locale + custom body + cookies
        let f = post_json(
            srv_addr,
            "/fetch",
            &json!({
                "url": format!("http://127.0.0.1:{}/api/search", target_addr.port()),
                "method": "POST",
                "content_type": "application/json",
                "body": "{\"q\":\"wien\"}",
                "cookies": "sid=abc123",
                "locale": "de-AT"
            }),
        )
        .await;
        assert_eq!(f["status"], 200);
        let parsed: Value = serde_json::from_str(f["body"].as_str().unwrap()).unwrap();
        assert_eq!(parsed["locale_ok"], true);
        assert_eq!(parsed["cookie_ok"], true);
        assert_eq!(parsed["echo"], "{\"q\":\"wien\"}");

        // 2. POST /render with ESM module + Web APIs + wait_for_selector + capture_responses + navigation_url + in_page_requests
        let r = post_json(
            srv_addr,
            "/render",
            &json!({
                "url": format!("http://127.0.0.1:{}/spa", target_addr.port()),
                "navigation_url": format!("http://127.0.0.1:{}/warmup", target_addr.port()),
                "locale": "de-AT",
                "wait_for_selector": ".listing-card",
                "capture_responses": ["/api/listings"],
                "in_page_requests": [{
                    "url": format!("http://127.0.0.1:{}/api/search", target_addr.port()),
                    "method": "POST",
                    "content_type": "application/json",
                    "body": "{\"from\":\"in_page\"}"
                }]
            }),
        )
        .await;
        assert_eq!(r["status"], 200);
        let html = r["html"].as_str().unwrap();
        assert!(
            html.contains("Flat-101:function:object:function"),
            "missing ESM/WebAPI hydration in html: {html}"
        );
        assert_eq!(r["captured_responses"].as_array().unwrap().len(), 1);
        assert!(
            r["captured_responses"][0]["body"]
                .as_str()
                .unwrap()
                .contains("Flat-101")
        );
        let ipr = &r["in_page_results"][0];
        assert_eq!(ipr["status"], 200);
        let ipr_body: Value = serde_json::from_str(ipr["body"].as_str().unwrap()).unwrap();
        assert_eq!(ipr_body["cookie_ok"], true);
        assert_eq!(ipr_body["locale_ok"], true);

        // 3. Runaway while(true){} script must terminate within timeout_ms (no hang!)
        let t0 = Instant::now();
        let h = post_json(
            srv_addr,
            "/render",
            &json!({
                "url": format!("http://127.0.0.1:{}/hang", target_addr.port()),
                "timeout_ms": 600
            }),
        )
        .await;
        assert_eq!(h["status"], 200);
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "hang script exceeded budget: {:?}",
            t0.elapsed()
        );
    }
}
