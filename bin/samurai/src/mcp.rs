//! Native Model Context Protocol (MCP) server over stdio (`samurai mcp`).
//!
//! Speaks JSON-RPC 2.0 newline-delimited messages directly from the single
//! `samurai` binary with zero Node.js or Python wrapper dependencies.

use std::io::{BufRead, Write};

use lb_agent::{
    AgentAction, AgentConfig, AgentSessionHandle, SessionCreateOptions, SessionManager,
};
use lb_ax::SnapshotOptions;
use lb_cdp::ws::base64_encode;
use serde_json::{Value, json};

/// Run the stdio MCP loop using a single stateful session backed by `cfg`.
pub fn run_stdio(cfg: AgentConfig) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("starting mcp runtime: {e}"))?;

    let mgr = SessionManager::new(cfg);
    let (_sid, session) = mgr.create_session(SessionCreateOptions::default())?;

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let line = line.map_err(|e| format!("reading mcp stdin: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                writeln!(out, "{err}").map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
                continue;
            }
        };
        if let Some(resp) = rt.block_on(handle_rpc(&session, &req)) {
            writeln!(out, "{resp}").map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Handle a single MCP JSON-RPC 2.0 request. Returns `None` for notifications.
pub async fn handle_rpc(session: &AgentSessionHandle, req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone();
    let method = req["method"].as_str().unwrap_or("");
    let params = &req["params"];

    let resp = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "samurai-browser",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            let args = &params["arguments"];
            match dispatch_tool(session, name, args).await {
                Ok(content) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": content, "isError": false }
                }),
                Err(msg) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    }
                }),
            }
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("unknown method: {other}") }
        }),
    };
    Some(resp)
}

async fn dispatch_tool(
    session: &AgentSessionHandle,
    name: &str,
    args: &Value,
) -> Result<Vec<Value>, String> {
    let max_chars = args["max_chars"].as_u64().unwrap_or(12_000) as usize;
    match name {
        "browser_navigate" => {
            let url = args["url"]
                .as_str()
                .ok_or_else(|| "missing required string argument: url".to_owned())?;
            let wait_ms = args["wait_ms"].as_u64().unwrap_or(0);
            let timeout_ms = args["timeout_ms"].as_u64().unwrap_or(10_000);
            let step = session
                .goto(url.to_owned(), wait_ms, timeout_ms, max_chars)
                .await?;
            let mut text = step.compact;
            if let Some(md) = step.markdown
                && !md.is_empty()
            {
                text.push_str("\n--- page_markdown ---\n");
                text.push_str(&md);
            }
            Ok(vec![json!({ "type": "text", "text": text })])
        }
        "browser_snapshot" => {
            let mode = args["mode"].as_str().unwrap_or("both");
            let include_hidden = args["include_hidden"].as_bool().unwrap_or(false);
            let rep = session
                .snapshot(
                    mode == "html",
                    false,
                    false,
                    1280,
                    800,
                    SnapshotOptions {
                        include_hidden,
                        include_layout: true,
                        max_chars,
                    },
                )
                .await?;
            let text = match mode {
                "ax" => rep.compact,
                "markdown" => rep.snapshot.markdown,
                "html" => rep.html.unwrap_or_default(),
                _ => format!(
                    "{}\n--- page_markdown ---\n{}",
                    rep.compact, rep.snapshot.markdown
                ),
            };
            Ok(vec![json!({ "type": "text", "text": text })])
        }
        "browser_click" => {
            let ref_id = args["ref"]
                .as_str()
                .ok_or_else(|| "missing required string argument: ref".to_owned())?;
            let step = session
                .act(
                    vec![AgentAction::Click {
                        ref_id: ref_id.to_owned(),
                    }],
                    max_chars,
                )
                .await?;
            Ok(vec![
                json!({ "type": "text", "text": format_step_diff(&step) }),
            ])
        }
        "browser_fill" => {
            let ref_id = args["ref"]
                .as_str()
                .ok_or_else(|| "missing required string argument: ref".to_owned())?;
            let value = args["value"]
                .as_str()
                .ok_or_else(|| "missing required string argument: value".to_owned())?;
            let step = session
                .act(
                    vec![AgentAction::Fill {
                        ref_id: ref_id.to_owned(),
                        value: value.to_owned(),
                    }],
                    max_chars,
                )
                .await?;
            Ok(vec![
                json!({ "type": "text", "text": format_step_diff(&step) }),
            ])
        }
        "browser_select" => {
            let ref_id = args["ref"]
                .as_str()
                .ok_or_else(|| "missing required string argument: ref".to_owned())?;
            let value = args["value"]
                .as_str()
                .ok_or_else(|| "missing required string argument: value".to_owned())?;
            let step = session
                .act(
                    vec![AgentAction::Select {
                        ref_id: ref_id.to_owned(),
                        value: value.to_owned(),
                    }],
                    max_chars,
                )
                .await?;
            Ok(vec![
                json!({ "type": "text", "text": format_step_diff(&step) }),
            ])
        }
        "browser_press" => {
            let key = args["key"]
                .as_str()
                .ok_or_else(|| "missing required string argument: key".to_owned())?;
            let step = session
                .act(
                    vec![AgentAction::Press {
                        key: key.to_owned(),
                    }],
                    max_chars,
                )
                .await?;
            Ok(vec![
                json!({ "type": "text", "text": format_step_diff(&step) }),
            ])
        }
        "browser_scroll" => {
            let dx = args["dx"].as_f64().unwrap_or(0.0);
            let dy = args["dy"].as_f64().unwrap_or(600.0);
            let step = session
                .act(vec![AgentAction::Scroll { dx, dy }], max_chars)
                .await?;
            Ok(vec![
                json!({ "type": "text", "text": format_step_diff(&step) }),
            ])
        }
        "browser_back" => {
            let step = session.act(vec![AgentAction::Back], max_chars).await?;
            Ok(vec![
                json!({ "type": "text", "text": format_step_diff(&step) }),
            ])
        }
        "browser_screenshot" => {
            let som = args["set_of_marks"].as_bool().unwrap_or(true);
            let width = args["width"].as_u64().unwrap_or(1280) as u32;
            let height = args["height"].as_u64().unwrap_or(800) as u32;
            let rep = session
                .snapshot(false, true, som, width, height, SnapshotOptions::default())
                .await?;
            let png = rep
                .png_bytes
                .ok_or_else(|| "failed to render wireframe screenshot".to_owned())?;
            Ok(vec![
                json!({
                    "type": "image",
                    "data": base64_encode(&png),
                    "mimeType": "image/png",
                }),
                json!({
                    "type": "text",
                    "text": rep.compact,
                }),
            ])
        }
        "browser_checkpoint" => {
            let id = session.checkpoint().await?;
            Ok(vec![
                json!({ "type": "text", "text": format!("checkpoint saved: {id}") }),
            ])
        }
        "browser_restore" => {
            let id = args["checkpoint_id"]
                .as_str()
                .ok_or_else(|| "missing required string argument: checkpoint_id".to_owned())?;
            let step = session.restore(id.to_owned(), max_chars).await?;
            Ok(vec![json!({ "type": "text", "text": step.compact })])
        }
        "browser_eval" => {
            let expr = args["expression"]
                .as_str()
                .ok_or_else(|| "missing required string argument: expression".to_owned())?;
            let step = session
                .act(
                    vec![AgentAction::Eval {
                        expression: expr.to_owned(),
                    }],
                    max_chars,
                )
                .await?;
            Ok(vec![json!({
                "type": "text",
                "text": step.eval_result.unwrap_or_else(|| "undefined".into())
            })])
        }
        other => Err(format!("unknown tool: {other}")),
    }
}

fn format_step_diff(step: &lb_agent::StepReply) -> String {
    let mut out = format!("url: {}\ntitle: {}\n", step.url, step.title);
    if let Some(d) = &step.diff_text {
        out.push_str("--- diff ---\n");
        out.push_str(d);
    } else {
        out.push_str(&step.compact);
    }
    out
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "browser_navigate",
            "description": "Navigate to a URL, execute JavaScript, sanitize CSS-hidden prompt injection, and return a compact @e1..@eN interactive element snapshot plus clean Markdown.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "http:// or https:// URL to open" },
                    "wait_ms": { "type": "integer", "description": "Extra ms to wait after load (default 0)" },
                    "max_chars": { "type": "integer", "description": "Max characters in response (default 12000)" }
                },
                "required": ["url"]
            }
        },
        {
            "name": "browser_snapshot",
            "description": "Return the current page as an @e1..@eN accessibility tree, clean Markdown, or HTML.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["both", "ax", "markdown", "html"] },
                    "max_chars": { "type": "integer" },
                    "include_hidden": { "type": "boolean" }
                }
            }
        },
        {
            "name": "browser_click",
            "description": "Click an interactive element by its @eN ref (follows links, submits forms, toggles checkboxes) and return a semantic diff.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Element ref from snapshot, e.g. @e3" },
                    "max_chars": { "type": "integer" }
                },
                "required": ["ref"]
            }
        },
        {
            "name": "browser_fill",
            "description": "Fill an input or textarea by its @eN ref and fire input/change events.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string" },
                    "value": { "type": "string" },
                    "max_chars": { "type": "integer" }
                },
                "required": ["ref", "value"]
            }
        },
        {
            "name": "browser_select",
            "description": "Select an option in a <select> combobox by its @eN ref and option value or label.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string" },
                    "value": { "type": "string" },
                    "max_chars": { "type": "integer" }
                },
                "required": ["ref", "value"]
            }
        },
        {
            "name": "browser_press",
            "description": "Press a keyboard key (e.g. Enter, Escape, Tab) on the currently focused element.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": { "type": "string" },
                    "max_chars": { "type": "integer" }
                },
                "required": ["key"]
            }
        },
        {
            "name": "browser_scroll",
            "description": "Scroll the viewport by (dx, dy) pixels.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dx": { "type": "number" },
                    "dy": { "type": "number" }
                }
            }
        },
        {
            "name": "browser_back",
            "description": "Navigate back to the previous page in session history.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "browser_screenshot",
            "description": "Render a lightweight wireframe PNG with Set-of-Marks (@e1..@eN) badges for visual grounding.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "set_of_marks": { "type": "boolean" },
                    "width": { "type": "integer" },
                    "height": { "type": "integer" }
                }
            }
        },
        {
            "name": "browser_checkpoint",
            "description": "Save an in-memory checkpoint of the current page URL, DOM, and storage for fast backtracking.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "browser_restore",
            "description": "Restore a previously saved in-memory checkpoint by checkpoint_id.",
            "inputSchema": {
                "type": "object",
                "properties": { "checkpoint_id": { "type": "string" } },
                "required": ["checkpoint_id"]
            }
        },
        {
            "name": "browser_eval",
            "description": "Evaluate a JavaScript expression in the current page realm.",
            "inputSchema": {
                "type": "object",
                "properties": { "expression": { "type": "string" } },
                "required": ["expression"]
            }
        }
    ])
}

#[cfg(all(test, feature = "chrome"))]
mod tests {
    use std::sync::Arc;

    use lb_net::ClientHelloProfile;
    use lb_persona::Persona;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn mcp_initialize_list_navigate_click_and_screenshot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let body = r#"<!doctype html><html><head><title>MCP Test</title></head><body><h1>Hello Agent</h1><button onclick="document.title='Clicked!'">Run</button></body></html>"#;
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
        let mgr = SessionManager::new(AgentConfig {
            persona: Arc::new(Persona::default_chrome()),
            tls_profile: Arc::new(profile),
            tcp_profile: None,
            default_proxy: None,
            danger_accept_invalid_certs: true,
            block_private_net: false,
            block_trackers: true,
            allowed_domains: Vec::new(),
            denied_domains: Vec::new(),
        });
        let (_sid, sess) = mgr.create_session(SessionCreateOptions::default()).unwrap();

        let init = handle_rpc(
            &sess,
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        )
        .await
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "samurai-browser");

        let tools = handle_rpc(
            &sess,
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        )
        .await
        .unwrap();
        assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 12);

        let nav = handle_rpc(
            &sess,
            &json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params": { "name": "browser_navigate", "arguments": { "url": format!("http://127.0.0.1:{}/", addr.port()) } }
            }),
        )
        .await
        .unwrap();
        assert_eq!(nav["result"]["isError"], false);
        assert!(
            nav["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("@e1 button")
        );

        let click = handle_rpc(
            &sess,
            &json!({
                "jsonrpc":"2.0","id":4,"method":"tools/call",
                "params": { "name": "browser_click", "arguments": { "ref": "@e1" } }
            }),
        )
        .await
        .unwrap();
        assert!(
            click["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Clicked!")
        );

        let shot = handle_rpc(
            &sess,
            &json!({
                "jsonrpc":"2.0","id":5,"method":"tools/call",
                "params": { "name": "browser_screenshot", "arguments": { "set_of_marks": true, "width": 640, "height": 400 } }
            }),
        )
        .await
        .unwrap();
        assert_eq!(shot["result"]["content"][0]["type"], "image");
        assert_eq!(shot["result"]["content"][0]["mimeType"], "image/png");
        assert!(
            shot["result"]["content"][0]["data"]
                .as_str()
                .unwrap()
                .starts_with("iVBOR")
        );
    }
}
