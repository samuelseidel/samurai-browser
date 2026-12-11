//! Engine-agnostic Web APIs over [`lb_dom::Document`]: DOM bindings, timers,
//! fetch/XHR queues, cookies, in-memory storage, console, `URL`, `performance`,
//! `crypto`, and persona-driven `navigator`.
//!
//! Nothing here imports V8 or SpiderMonkey directly: it implements
//! [`lb_js::HostHandler`] and pairs with `runtime.js` (compiled once into a
//! startup snapshot by `lb-js`).

pub mod audio;
pub mod webgl;

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::rc::Rc;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lb_dom::{Document, Namespace, NodeId, NodeKind};
use lb_js::{HostHandler, JsError};
use lb_layout::LayoutEngine;
use lb_paint::Canvas2D;
use lb_persona::sfc32::Sfc32;
use lb_persona::{BrowserFamily, Persona};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

/// Pure-JS Web API & DOM bootstrap script, suitable for compiling into an
/// engine startup snapshot via [`lb_js::build_startup_snapshot`].
pub const RUNTIME_JS: &str = include_str!("runtime.js");

/// Global bootstrap entry point name inside [`RUNTIME_JS`].
pub const BOOTSTRAP_FN: &str = "__samurai_bootstrap";

/// Process-wide cached startup snapshot of [`RUNTIME_JS`].
static SNAPSHOT_CACHE: OnceLock<Result<Arc<[u8]>, String>> = OnceLock::new();

/// Return the cached V8 startup snapshot containing [`RUNTIME_JS`].
pub fn runtime_snapshot() -> Result<Arc<[u8]>, JsError> {
    match SNAPSHOT_CACHE
        .get_or_init(|| lb_js::build_startup_snapshot(RUNTIME_JS).map_err(|e| e.to_string()))
    {
        Ok(bytes) => Ok(Arc::clone(bytes)),
        Err(e) => Err(JsError::new(e.clone())),
    }
}

/// Captured `console.*` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleMessage {
    pub level: String,
    pub message: String,
}

/// Pending JS `fetch()` or async `XMLHttpRequest` waiting on the event loop.
#[derive(Debug, Clone)]
pub struct PendingFetch {
    pub id: u32,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Completed fetch response passed back into JS.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchOutcome {
    pub id: u32,
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub url: String,
    pub redirected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Scheduled JS timer (`setTimeout`, `setInterval`, `requestAnimationFrame`).
#[derive(Debug, Clone)]
pub struct ScheduledTimer {
    pub id: u32,
    pub due: Instant,
    pub delay: Duration,
    pub interval: bool,
}

/// Synchronous fetch callback used only for synchronous `XMLHttpRequest`.
pub type SyncFetchFn = Box<dyn FnMut(PendingFetch) -> FetchOutcome>;

/// Per-page Web API host state.
pub struct WebRuntime {
    pub document: Rc<RefCell<Document>>,
    pub persona: Arc<Persona>,
    pub url: Url,
    pub referrer: String,
    pub console: Vec<ConsoleMessage>,
    pub pending_fetches: VecDeque<PendingFetch>,
    pub timers: Vec<ScheduledTimer>,
    pub pending_dynamic_scripts: VecDeque<NodeId>,
    pub local_storage: BTreeMap<String, String>,
    pub session_storage: BTreeMap<String, String>,
    pub cookies: BTreeMap<String, String>,
    pub set_cookie_headers: Vec<String>,
    /// URL requested by a link click, form submission, or `location.href = ...`
    /// that `lb-page` should navigate to after the current JS turn settles.
    pub pending_navigation: Option<String>,
    sync_fetcher: Option<SyncFetchFn>,
    next_fetch_id: u32,
    next_timer_id: u32,
    started_at: Instant,
    rng: Sfc32,
    canvases: HashMap<NodeId, Canvas2D>,
    layout: LayoutEngine,
}

impl WebRuntime {
    pub fn new(
        document: Rc<RefCell<Document>>,
        persona: Arc<Persona>,
        url: Url,
        initial_cookie_header: Option<&str>,
    ) -> Self {
        let mut cookies = BTreeMap::new();
        if let Some(hdr) = initial_cookie_header {
            for pair in hdr.split(';') {
                if let Some((k, v)) = pair.trim().split_once('=') {
                    cookies.insert(k.trim().to_owned(), v.trim().to_owned());
                }
            }
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        let seed = nanos.to_be_bytes();
        Self {
            document,
            persona,
            url,
            referrer: String::new(),
            console: Vec::new(),
            pending_fetches: VecDeque::new(),
            timers: Vec::new(),
            pending_dynamic_scripts: VecDeque::new(),
            local_storage: BTreeMap::new(),
            session_storage: BTreeMap::new(),
            cookies,
            set_cookie_headers: Vec::new(),
            pending_navigation: None,
            sync_fetcher: None,
            next_fetch_id: 1,
            next_timer_id: 1,
            started_at: Instant::now(),
            rng: Sfc32::new(seed),
            canvases: HashMap::new(),
            layout: LayoutEngine::new(),
        }
    }

    /// Release lazily-built layout and style caches (e.g. when a page goes idle).
    pub fn clear_caches(&mut self) {
        self.layout.clear();
    }

    pub fn set_sync_fetcher(&mut self, f: SyncFetchFn) {
        self.sync_fetcher = Some(f);
    }

    /// Build the immutable JSON config passed into `runtime.js` from `Arc<Persona>`.
    pub fn bootstrap_config_json(&self) -> String {
        let p = &self.persona;
        let languages = if p.locale.languages.is_empty() {
            parse_accept_language(&p.accept_language)
        } else {
            p.locale.languages.clone()
        };
        let user_agent_data = if p.family == BrowserFamily::Chrome {
            let brands = p
                .sec_ch_ua
                .as_deref()
                .map(parse_sec_ch_ua)
                .unwrap_or_default();
            Some(json!({
                "brands": brands,
                "mobile": p.sec_ch_ua_mobile.as_deref() == Some("?1"),
                "platform": p.sec_ch_ua_platform.as_deref().unwrap_or("Windows"),
            }))
        } else {
            None
        };
        let time_origin = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64() * 1000.0);

        json!({
            "url": self.url.as_str(),
            "referrer": self.referrer,
            "family": p.family.as_str(),
            "userAgent": p.user_agent,
            "platform": p.hardware.platform,
            "languages": languages,
            "userAgentData": user_agent_data,
            "timeOrigin": time_origin,
            "screen": {
                "width": p.screen.width,
                "height": p.screen.height,
                "availWidth": p.screen.avail_width,
                "availHeight": p.screen.avail_height,
                "innerWidth": p.screen.inner_width,
                "innerHeight": p.screen.inner_height,
                "colorDepth": p.screen.color_depth,
                "devicePixelRatio": p.screen.device_pixel_ratio,
            },
            "hardware": {
                "platform": p.hardware.platform,
                "concurrency": p.hardware.concurrency,
                "deviceMemory": p.hardware.device_memory,
                "maxTouchPoints": p.hardware.max_touch_points,
                "gpuVendor": p.hardware.gpu_vendor,
                "gpuRenderer": p.hardware.gpu_renderer,
                "webglMaxTextureSize": p.hardware.webgl_max_texture_size,
                "webglMaxViewportDims": p.hardware.webgl_max_viewport_dims,
                "webglExtensions": p.hardware.webgl_extensions,
            },
            "locale": {
                "language": p.locale.language,
                "languages": languages,
                "timezone": p.locale.timezone,
                "timezoneOffsetMinutes": p.locale.timezone_offset_minutes,
            },
        })
        .to_string()
    }

    /// Pop the next ready timer whose `due <= now`. If it's an interval,
    /// reschedule it.
    pub fn pop_due_timer(&mut self, now: Instant) -> Option<u32> {
        let pos = self
            .timers
            .iter()
            .enumerate()
            .filter(|(_, t)| t.due <= now)
            .min_by_key(|(_, t)| t.due)
            .map(|(i, _)| i)?;
        let timer = self.timers.remove(pos);
        if timer.interval {
            let next_delay = timer.delay.max(Duration::from_millis(4));
            self.timers.push(ScheduledTimer {
                id: timer.id,
                due: now + next_delay,
                delay: next_delay,
                interval: true,
            });
        }
        Some(timer.id)
    }

    /// Earliest `due` timestamp among pending non-interval timers (or all timers).
    pub fn next_timer_due(&self, include_intervals: bool) -> Option<Instant> {
        self.timers
            .iter()
            .filter(|t| include_intervals || !t.interval)
            .map(|t| t.due)
            .min()
    }

    fn record_dynamic_scripts(&mut self, inserted: NodeId) {
        let doc = self.document.borrow();
        if !doc.is_connected(inserted) {
            return;
        }
        let mut check = vec![inserted];
        check.extend(doc.descendants(inserted));
        for id in check {
            if doc.tag_name(id) == Some("script") {
                self.pending_dynamic_scripts.push_back(id);
            }
        }
    }

    fn node_info_json(&self, id: NodeId) -> Option<Value> {
        let doc = self.document.borrow();
        let node = doc.get(id)?;
        let v = match &node.kind {
            NodeKind::Document => json!({ "id": id.0, "type": 9 }),
            NodeKind::Element(el) => json!({
                "id": id.0,
                "type": 1,
                "tag": el.tag,
                "ns": el.namespace.uri(),
            }),
            NodeKind::Text(_) => json!({ "id": id.0, "type": 3 }),
            NodeKind::Comment(_) => json!({ "id": id.0, "type": 8 }),
            NodeKind::DocumentType {
                name,
                public_id,
                system_id,
            } => json!({
                "id": id.0,
                "type": 10,
                "name": name,
                "publicId": public_id,
                "systemId": system_id,
            }),
            NodeKind::DocumentFragment => json!({ "id": id.0, "type": 11 }),
        };
        Some(v)
    }
}

impl HostHandler for WebRuntime {
    fn call(&mut self, op: &str, payload: &str) -> Result<String, String> {
        let arg: Value = if payload.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(payload).map_err(|e| format!("bad host payload for {op}: {e}"))?
        };
        let res = self.dispatch(op, &arg)?;
        Ok(res.to_string())
    }
}

impl WebRuntime {
    fn dispatch(&mut self, op: &str, arg: &Value) -> Result<Value, String> {
        match op {
            // ---- DOM inspection & creation ----
            "dom.info" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(self.node_info_json(id).unwrap_or(Value::Null))
            }
            "dom.documentElement" => Ok(opt_id(self.document.borrow().document_element())),
            "dom.head" => Ok(opt_id(self.document.borrow().head())),
            "dom.body" => Ok(opt_id(self.document.borrow().body())),
            "dom.getTitle" => Ok(json!(self.document.borrow().title())),
            "dom.setTitle" => {
                self.document.borrow_mut().set_title(req_str(arg, "title")?);
                Ok(Value::Null)
            }
            "dom.createElement" => {
                let id = self
                    .document
                    .borrow_mut()
                    .create_element(req_str(arg, "tag")?);
                Ok(json!(id.0))
            }
            "dom.createElementNS" => {
                let ns = Namespace::from_uri(arg["ns"].as_str().unwrap_or(""));
                let tag = req_str(arg, "tag")?;
                let id = self
                    .document
                    .borrow_mut()
                    .create_element_ns(tag, ns, Vec::new());
                Ok(json!(id.0))
            }
            "dom.createText" => {
                let id = self
                    .document
                    .borrow_mut()
                    .create_text(arg["text"].as_str().unwrap_or(""));
                Ok(json!(id.0))
            }
            "dom.createComment" => {
                let id = self
                    .document
                    .borrow_mut()
                    .create_comment(arg["text"].as_str().unwrap_or(""));
                Ok(json!(id.0))
            }
            "dom.createFragment" => {
                let id = self.document.borrow_mut().create_fragment();
                Ok(json!(id.0))
            }

            // ---- DOM traversal ----
            "dom.parent" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(opt_id(
                    self.document.borrow().get(id).and_then(|n| n.parent),
                ))
            }
            "dom.firstChild" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(opt_id(
                    self.document.borrow().get(id).and_then(|n| n.first_child),
                ))
            }
            "dom.lastChild" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(opt_id(
                    self.document.borrow().get(id).and_then(|n| n.last_child),
                ))
            }
            "dom.nextSibling" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(opt_id(
                    self.document.borrow().get(id).and_then(|n| n.next_sibling),
                ))
            }
            "dom.prevSibling" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(opt_id(
                    self.document.borrow().get(id).and_then(|n| n.prev_sibling),
                ))
            }
            "dom.children" => {
                let id = NodeId(req_u32(arg, "id")?);
                let kids: Vec<u32> = self
                    .document
                    .borrow()
                    .children(id)
                    .into_iter()
                    .map(|n| n.0)
                    .collect();
                Ok(json!(kids))
            }
            "dom.elementChildren" => {
                let id = NodeId(req_u32(arg, "id")?);
                let kids: Vec<u32> = self
                    .document
                    .borrow()
                    .element_children(id)
                    .into_iter()
                    .map(|n| n.0)
                    .collect();
                Ok(json!(kids))
            }
            "dom.firstElementChild" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(opt_id(self.document.borrow().first_element_child(id)))
            }
            "dom.lastElementChild" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(opt_id(self.document.borrow().last_element_child(id)))
            }
            "dom.nextElementSibling" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(opt_id(self.document.borrow().next_element_sibling(id)))
            }
            "dom.prevElementSibling" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(opt_id(self.document.borrow().prev_element_sibling(id)))
            }
            "dom.isConnected" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(json!(self.document.borrow().is_connected(id)))
            }
            "dom.contains" => {
                let anc = NodeId(req_u32(arg, "ancestor")?);
                let tgt = NodeId(req_u32(arg, "target")?);
                Ok(json!(self.document.borrow().contains(anc, tgt)))
            }

            // ---- DOM mutations ----
            "dom.appendChild" => {
                let parent = NodeId(req_u32(arg, "parent")?);
                let child = NodeId(req_u32(arg, "child")?);
                // Capture fragment children before splicing so dynamic <script>s inside fragments are detected.
                let inserted: Vec<NodeId> = {
                    let doc = self.document.borrow();
                    if matches!(doc.node(child).kind, NodeKind::DocumentFragment) {
                        doc.children(child)
                    } else {
                        vec![child]
                    }
                };
                self.document.borrow_mut().append_child(parent, child);
                for id in inserted {
                    self.record_dynamic_scripts(id);
                }
                Ok(Value::Null)
            }
            "dom.insertBefore" => {
                let parent = NodeId(req_u32(arg, "parent")?);
                let child = NodeId(req_u32(arg, "child")?);
                let ref_child = arg["refChild"].as_u64().map(|v| NodeId(v as u32));
                let inserted: Vec<NodeId> = {
                    let doc = self.document.borrow();
                    if matches!(doc.node(child).kind, NodeKind::DocumentFragment) {
                        doc.children(child)
                    } else {
                        vec![child]
                    }
                };
                self.document
                    .borrow_mut()
                    .insert_before(parent, child, ref_child);
                for id in inserted {
                    self.record_dynamic_scripts(id);
                }
                Ok(Value::Null)
            }
            "dom.removeChild" => {
                let parent = NodeId(req_u32(arg, "parent")?);
                let child = NodeId(req_u32(arg, "child")?);
                self.document.borrow_mut().remove_child(parent, child);
                Ok(Value::Null)
            }
            "dom.replaceChild" => {
                let parent = NodeId(req_u32(arg, "parent")?);
                let new_child = NodeId(req_u32(arg, "newChild")?);
                let old_child = NodeId(req_u32(arg, "oldChild")?);
                self.document
                    .borrow_mut()
                    .replace_child(parent, new_child, old_child);
                self.record_dynamic_scripts(new_child);
                Ok(Value::Null)
            }
            "dom.cloneNode" => {
                let id = NodeId(req_u32(arg, "id")?);
                let deep = arg["deep"].as_bool().unwrap_or(false);
                let copy = self.document.borrow_mut().clone_node(id, deep);
                Ok(json!(copy.0))
            }
            "dom.getText" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(json!(self.document.borrow().text_content(id)))
            }
            "dom.setText" => {
                let id = NodeId(req_u32(arg, "id")?);
                let text = arg["text"].as_str().unwrap_or("");
                self.document.borrow_mut().set_text_content(id, text);
                Ok(Value::Null)
            }
            "dom.getInnerHtml" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(json!(self.document.borrow().inner_html(id)))
            }
            "dom.setInnerHtml" => {
                let id = NodeId(req_u32(arg, "id")?);
                let html = arg["html"].as_str().unwrap_or("");
                self.document.borrow_mut().set_inner_html(id, html);
                Ok(Value::Null)
            }
            "dom.getOuterHtml" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(json!(self.document.borrow().outer_html(id)))
            }
            "dom.getInnerText" => {
                let id = NodeId(req_u32(arg, "id")?);
                Ok(json!(self.document.borrow().node_to_text(id)))
            }
            "dom.docWrite" => {
                let html = arg["html"].as_str().unwrap_or("");
                let mut doc = self.document.borrow_mut();
                let target = doc
                    .body()
                    .or_else(|| doc.document_element())
                    .unwrap_or(NodeId::DOCUMENT);
                let nodes = doc.parse_fragment_into(html, "body");
                for n in nodes {
                    doc.append_child(target, n);
                }
                Ok(Value::Null)
            }

            // ---- Attributes ----
            "dom.getAttr" => {
                let id = NodeId(req_u32(arg, "id")?);
                let name = req_str(arg, "name")?;
                Ok(json!(self.document.borrow().get_attribute(id, name)))
            }
            "dom.setAttr" => {
                let id = NodeId(req_u32(arg, "id")?);
                let name = req_str(arg, "name")?;
                let value = arg["value"].as_str().unwrap_or("");
                self.document.borrow_mut().set_attribute(id, name, value);
                Ok(Value::Null)
            }
            "dom.removeAttr" => {
                let id = NodeId(req_u32(arg, "id")?);
                let name = req_str(arg, "name")?;
                self.document.borrow_mut().remove_attribute(id, name);
                Ok(Value::Null)
            }
            "dom.hasAttr" => {
                let id = NodeId(req_u32(arg, "id")?);
                let name = req_str(arg, "name")?;
                Ok(json!(self.document.borrow().has_attribute(id, name)))
            }
            "dom.getAttrs" => {
                let id = NodeId(req_u32(arg, "id")?);
                let doc = self.document.borrow();
                let attrs: Vec<(&str, &str)> = doc
                    .get(id)
                    .and_then(|n| n.as_element())
                    .map(|e| {
                        e.attrs
                            .iter()
                            .map(|a| (a.name.as_str(), a.value.as_str()))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(json!(attrs))
            }

            // ---- Queries & Selectors ----
            "dom.getById" => {
                let target = req_str(arg, "id")?;
                Ok(opt_id(self.document.borrow().get_element_by_id(target)))
            }
            "dom.getByTag" => {
                let id = NodeId(req_u32(arg, "id")?);
                let tag = req_str(arg, "tag")?;
                let ids: Vec<u32> = self
                    .document
                    .borrow()
                    .get_elements_by_tag_name(id, tag)
                    .into_iter()
                    .map(|n| n.0)
                    .collect();
                Ok(json!(ids))
            }
            "dom.getByClass" => {
                let id = NodeId(req_u32(arg, "id")?);
                let names = req_str(arg, "names")?;
                let ids: Vec<u32> = self
                    .document
                    .borrow()
                    .get_elements_by_class_name(id, names)
                    .into_iter()
                    .map(|n| n.0)
                    .collect();
                Ok(json!(ids))
            }
            "dom.querySelector" => {
                let id = NodeId(req_u32(arg, "id")?);
                let sel = req_str(arg, "selector")?;
                let found = self
                    .document
                    .borrow()
                    .query_selector(id, sel)
                    .map_err(|e| e.to_string())?;
                Ok(opt_id(found))
            }
            "dom.querySelectorAll" => {
                let id = NodeId(req_u32(arg, "id")?);
                let sel = req_str(arg, "selector")?;
                let ids: Vec<u32> = self
                    .document
                    .borrow()
                    .query_selector_all(id, sel)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(|n| n.0)
                    .collect();
                Ok(json!(ids))
            }
            "dom.matches" => {
                let id = NodeId(req_u32(arg, "id")?);
                let sel = req_str(arg, "selector")?;
                let ok = self
                    .document
                    .borrow()
                    .matches_selector(id, sel)
                    .map_err(|e| e.to_string())?;
                Ok(json!(ok))
            }
            "dom.closest" => {
                let id = NodeId(req_u32(arg, "id")?);
                let sel = req_str(arg, "selector")?;
                let found = self
                    .document
                    .borrow()
                    .closest(id, sel)
                    .map_err(|e| e.to_string())?;
                Ok(opt_id(found))
            }

            // ---- URL & Navigation ----
            "url.parse" => {
                let input = req_str(arg, "input")?;
                let parsed = match arg["base"].as_str() {
                    Some(base) => Url::parse(base).and_then(|b| b.join(input)),
                    None => Url::parse(input),
                };
                match parsed {
                    Ok(u) => {
                        let port = u.port().map_or_else(String::new, |p| p.to_string());
                        let hostname = u.host_str().unwrap_or("").to_owned();
                        let host = if port.is_empty() {
                            hostname.clone()
                        } else {
                            format!("{hostname}:{port}")
                        };
                        let search = u.query().map_or_else(String::new, |q| format!("?{q}"));
                        let hash = u.fragment().map_or_else(String::new, |f| format!("#{f}"));
                        let origin = u.origin().ascii_serialization();
                        Ok(json!({
                            "href": u.as_str(),
                            "protocol": format!("{}:", u.scheme()),
                            "username": u.username(),
                            "password": u.password().unwrap_or(""),
                            "host": host,
                            "hostname": hostname,
                            "port": port,
                            "pathname": u.path(),
                            "search": search,
                            "hash": hash,
                            "origin": origin,
                        }))
                    }
                    Err(e) => Ok(json!({ "error": e.to_string() })),
                }
            }
            "nav.setUrl" => {
                if let Ok(u) = Url::parse(req_str(arg, "url")?) {
                    self.url = u;
                }
                Ok(Value::Null)
            }
            "nav.request" => {
                if let Ok(u) = self.url.join(req_str(arg, "url")?) {
                    self.pending_navigation = Some(u.as_str().to_owned());
                }
                Ok(Value::Null)
            }

            // ---- Cookies ----
            "cookie.get" => {
                let joined = self
                    .cookies
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                Ok(json!(joined))
            }
            "cookie.set" => {
                let raw = req_str(arg, "value")?;
                self.set_cookie_headers.push(raw.to_owned());
                if let Some(first) = raw.split(';').next()
                    && let Some((k, v)) = first.split_once('=')
                {
                    self.cookies
                        .insert(k.trim().to_owned(), v.trim().to_owned());
                }
                Ok(Value::Null)
            }

            // ---- Network (fetch / XHR) ----
            "net.fetchStart" => {
                let req = parse_fetch_req(self.next_fetch_id, arg)?;
                self.next_fetch_id += 1;
                let id = req.id;
                self.pending_fetches.push_back(req);
                Ok(json!(id))
            }
            "net.fetchSync" => {
                let req = parse_fetch_req(0, arg)?;
                let outcome = match self.sync_fetcher.as_mut() {
                    Some(f) => f(req),
                    None => FetchOutcome {
                        id: 0,
                        status: 0,
                        status_text: String::new(),
                        headers: Vec::new(),
                        body: String::new(),
                        url: String::new(),
                        redirected: false,
                        error: Some("synchronous fetch not available in this context".into()),
                    },
                };
                serde_json::to_value(outcome).map_err(|e| e.to_string())
            }

            // ---- Timers ----
            "timer.set" => {
                let delay_ms = arg["delayMs"].as_f64().unwrap_or(0.0).clamp(0.0, 60_000.0);
                let interval = arg["interval"].as_bool().unwrap_or(false);
                let id = self.next_timer_id;
                self.next_timer_id += 1;
                let delay = Duration::from_secs_f64(delay_ms / 1000.0);
                self.timers.push(ScheduledTimer {
                    id,
                    due: Instant::now() + delay,
                    delay,
                    interval,
                });
                Ok(json!(id))
            }
            "timer.clear" => {
                let id = req_u32(arg, "id")?;
                self.timers.retain(|t| t.id != id);
                Ok(Value::Null)
            }

            // ---- Storage (in-memory only) ----
            "storage.len" => {
                let map = self.storage_map(req_str(arg, "kind")?);
                Ok(json!(map.len()))
            }
            "storage.key" => {
                let idx = arg["index"].as_u64().unwrap_or(0) as usize;
                let map = self.storage_map(req_str(arg, "kind")?);
                Ok(json!(map.keys().nth(idx).cloned()))
            }
            "storage.get" => {
                let key = req_str(arg, "key")?;
                let map = self.storage_map(req_str(arg, "kind")?);
                Ok(json!(map.get(key).cloned()))
            }
            "storage.set" => {
                let key = req_str(arg, "key")?.to_owned();
                let val = arg["value"].as_str().unwrap_or("").to_owned();
                let map = self.storage_map_mut(req_str(arg, "kind")?);
                map.insert(key, val);
                Ok(Value::Null)
            }
            "storage.remove" => {
                let key = req_str(arg, "key")?;
                let map = self.storage_map_mut(req_str(arg, "kind")?);
                map.remove(key);
                Ok(Value::Null)
            }
            "storage.clear" => {
                self.storage_map_mut(req_str(arg, "kind")?).clear();
                Ok(Value::Null)
            }

            // ---- Performance, Console, Crypto, Base64 ----
            "perf.now" => {
                // Chrome: 100 µs (0.1 ms) resolution; Firefox: 1 ms resolution (ARCHITECTURE.md).
                let raw_ms = self.started_at.elapsed().as_secs_f64() * 1000.0;
                let quantized = match self.persona.family {
                    BrowserFamily::Chrome => (raw_ms * 10.0).floor() / 10.0,
                    BrowserFamily::Firefox => raw_ms.floor(),
                };
                Ok(json!(quantized))
            }
            "console.log" => {
                self.console.push(ConsoleMessage {
                    level: arg["level"].as_str().unwrap_or("log").to_owned(),
                    message: arg["message"].as_str().unwrap_or("").to_owned(),
                });
                Ok(Value::Null)
            }
            "util.btoa" => {
                let input = arg["input"].as_str().unwrap_or("");
                let bytes: Result<Vec<u8>, String> = input
                    .chars()
                    .map(|c| {
                        u8::try_from(c as u32).map_err(|_| {
                            "InvalidCharacterError: character out of Latin1 range".into()
                        })
                    })
                    .collect();
                Ok(json!(b64_encode(&bytes?)))
            }
            "util.atob" => {
                let input = arg["input"].as_str().unwrap_or("");
                let bytes = b64_decode(input)?;
                let out: String = bytes.into_iter().map(char::from).collect();
                Ok(json!(out))
            }
            "crypto.randomBytes" => {
                let len = (arg["len"].as_u64().unwrap_or(0) as usize).min(65_536);
                let mut out = Vec::with_capacity(len);
                while out.len() < len {
                    for b in self.rng.next_u32().to_le_bytes() {
                        if out.len() < len {
                            out.push(b);
                        }
                    }
                }
                Ok(json!(out))
            }
            "crypto.uuid" => {
                let mut b = [0u8; 16];
                for chunk in b.as_chunks_mut::<4>().0 {
                    *chunk = self.rng.next_u32().to_le_bytes();
                }
                b[6] = (b[6] & 0x0f) | 0x40;
                b[8] = (b[8] & 0x3f) | 0x80;
                let uuid = format!(
                    "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    b[0],
                    b[1],
                    b[2],
                    b[3],
                    b[4],
                    b[5],
                    b[6],
                    b[7],
                    b[8],
                    b[9],
                    b[10],
                    b[11],
                    b[12],
                    b[13],
                    b[14],
                    b[15]
                );
                Ok(json!(uuid))
            }

            // ---- Canvas 2D (lazy CPU rasterizer via lb-paint) ----
            "canvas.op" => {
                let id = NodeId(req_u32(arg, "id")?);
                let cmd = req_str(arg, "cmd")?;
                let c = self.ensure_canvas(id);
                match cmd {
                    "resize" => {
                        let w = arg["w"].as_u64().unwrap_or(300) as u32;
                        let h = arg["h"].as_u64().unwrap_or(150) as u32;
                        c.resize(w, h);
                    }
                    "setFillStyle" => {
                        if let Some(s) = arg["value"].as_str() {
                            c.set_fill_style(s);
                        }
                    }
                    "setStrokeStyle" => {
                        if let Some(s) = arg["value"].as_str() {
                            c.set_stroke_style(s);
                        }
                    }
                    "setLineWidth" => {
                        if let Some(w) = arg["value"].as_f64() {
                            c.set_line_width(w as f32);
                        }
                    }
                    "setGlobalAlpha" => {
                        if let Some(a) = arg["value"].as_f64() {
                            c.set_global_alpha(a as f32);
                        }
                    }
                    "setFont" => {
                        if let Some(f) = arg["value"].as_str() {
                            c.set_font(f);
                        }
                    }
                    "save" => c.save(),
                    "restore" => c.restore(),
                    "translate" => c.translate(f32_arg(arg, "x"), f32_arg(arg, "y")),
                    "scale" => c.scale(f32_arg(arg, "x"), f32_arg(arg, "y")),
                    "rotate" => c.rotate(f32_arg(arg, "angle")),
                    "setTransform" => c.set_transform(
                        f32_arg(arg, "a"),
                        f32_arg(arg, "b"),
                        f32_arg(arg, "c"),
                        f32_arg(arg, "d"),
                        f32_arg(arg, "e"),
                        f32_arg(arg, "f"),
                    ),
                    "resetTransform" => c.reset_transform(),
                    "fillRect" => c.fill_rect(
                        f32_arg(arg, "x"),
                        f32_arg(arg, "y"),
                        f32_arg(arg, "w"),
                        f32_arg(arg, "h"),
                    ),
                    "strokeRect" => c.stroke_rect(
                        f32_arg(arg, "x"),
                        f32_arg(arg, "y"),
                        f32_arg(arg, "w"),
                        f32_arg(arg, "h"),
                    ),
                    "clearRect" => c.clear_rect(
                        f32_arg(arg, "x"),
                        f32_arg(arg, "y"),
                        f32_arg(arg, "w"),
                        f32_arg(arg, "h"),
                    ),
                    "beginPath" => c.begin_path(),
                    "moveTo" => c.move_to(f32_arg(arg, "x"), f32_arg(arg, "y")),
                    "lineTo" => c.line_to(f32_arg(arg, "x"), f32_arg(arg, "y")),
                    "quadTo" => c.quad_to(
                        f32_arg(arg, "cx"),
                        f32_arg(arg, "cy"),
                        f32_arg(arg, "x"),
                        f32_arg(arg, "y"),
                    ),
                    "cubicTo" => c.cubic_to(
                        f32_arg(arg, "x1"),
                        f32_arg(arg, "y1"),
                        f32_arg(arg, "x2"),
                        f32_arg(arg, "y2"),
                        f32_arg(arg, "x"),
                        f32_arg(arg, "y"),
                    ),
                    "rect" => c.rect(
                        f32_arg(arg, "x"),
                        f32_arg(arg, "y"),
                        f32_arg(arg, "w"),
                        f32_arg(arg, "h"),
                    ),
                    "arc" => c.arc(
                        f32_arg(arg, "x"),
                        f32_arg(arg, "y"),
                        f32_arg(arg, "r"),
                        f32_arg(arg, "start"),
                        f32_arg(arg, "end"),
                        arg["ccw"].as_bool().unwrap_or(false),
                    ),
                    "closePath" => c.close_path(),
                    "fill" => c.fill(),
                    "stroke" => c.stroke(),
                    "fillText" => {
                        let text = arg["text"].as_str().unwrap_or("");
                        c.draw_text(text, f32_arg(arg, "x"), f32_arg(arg, "y"), false);
                    }
                    "strokeText" => {
                        let text = arg["text"].as_str().unwrap_or("");
                        c.draw_text(text, f32_arg(arg, "x"), f32_arg(arg, "y"), true);
                    }
                    _ => {}
                }
                Ok(Value::Null)
            }
            "canvas.measureText" => {
                let id = NodeId(req_u32(arg, "id")?);
                let text = arg["text"].as_str().unwrap_or("");
                let w = self.ensure_canvas(id).measure_text_width(text);
                Ok(json!({ "width": w }))
            }
            "canvas.getImageData" => {
                let id = NodeId(req_u32(arg, "id")?);
                let sx = arg["x"].as_i64().unwrap_or(0) as i32;
                let sy = arg["y"].as_i64().unwrap_or(0) as i32;
                let sw = arg["w"].as_u64().unwrap_or(1).clamp(1, 4096) as u32;
                let sh = arg["h"].as_u64().unwrap_or(1).clamp(1, 4096) as u32;
                let seed = self.persona.seeds.canvas;
                let pixels = self.ensure_canvas(id).get_image_data(sx, sy, sw, sh, seed);
                Ok(json!(pixels))
            }
            "canvas.toDataURL" => {
                let id = NodeId(req_u32(arg, "id")?);
                let seed = self.persona.seeds.canvas;
                let png = self.ensure_canvas(id).to_png_bytes(seed)?;
                Ok(json!(format!("data:image/png;base64,{}", b64_encode(&png))))
            }

            // ---- WebGL readback ----
            "webgl.readPixels" => {
                let w = arg["w"].as_u64().unwrap_or(1).clamp(1, 1024) as u32;
                let h = arg["h"].as_u64().unwrap_or(1).clamp(1, 1024) as u32;
                let clear = [
                    arg["clear"][0].as_f64().unwrap_or(0.0) as f32,
                    arg["clear"][1].as_f64().unwrap_or(0.0) as f32,
                    arg["clear"][2].as_f64().unwrap_or(0.0) as f32,
                    arg["clear"][3].as_f64().unwrap_or(1.0) as f32,
                ];
                let draws = arg["draws"].as_u64().unwrap_or(0) as u32;
                let pixels =
                    webgl::seeded_read_pixels(w, h, clear, draws, self.persona.seeds.webgl);
                Ok(json!(pixels))
            }

            // ---- OfflineAudioContext DSP ----
            "audio.render" => {
                let params: audio::AudioRenderParams =
                    serde_json::from_value(arg.clone()).map_err(|e| e.to_string())?;
                let samples = audio::render_offline_audio(&params, self.persona.seeds.audio);
                Ok(json!(samples))
            }

            // ---- Lazy CSS + Taffy Layout ----
            "layout.rect" => {
                let id = NodeId(req_u32(arg, "id")?);
                let doc = self.document.borrow();
                let r = self.layout.rect_of(&doc, &self.persona, id);
                Ok(json!({
                    "x": r.x,
                    "y": r.y,
                    "width": r.width,
                    "height": r.height,
                }))
            }
            "layout.computedStyle" => {
                let id = NodeId(req_u32(arg, "id")?);
                let doc = self.document.borrow();
                let style = self.layout.computed_style(&doc, id);
                Ok(json!(style.props))
            }
            "layout.elementFromPoint" => {
                let x = f32_arg(arg, "x");
                let y = f32_arg(arg, "y");
                let doc = self.document.borrow();
                Ok(opt_id(self.layout.element_from_point(
                    &doc,
                    &self.persona,
                    x,
                    y,
                )))
            }

            other => Err(format!("unknown host op: {other}")),
        }
    }

    fn ensure_canvas(&mut self, id: NodeId) -> &mut Canvas2D {
        if !self.canvases.contains_key(&id) {
            let (w, h) = {
                let doc = self.document.borrow();
                let w = doc
                    .get_attribute(id, "width")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(300);
                let h = doc
                    .get_attribute(id, "height")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(150);
                (w, h)
            };
            self.canvases.insert(id, Canvas2D::new(w, h));
        }
        self.canvases
            .get_mut(&id)
            .expect("canvas inserted immediately above")
    }

    fn storage_map(&self, kind: &str) -> &BTreeMap<String, String> {
        if kind == "session" {
            &self.session_storage
        } else {
            &self.local_storage
        }
    }

    fn storage_map_mut(&mut self, kind: &str) -> &mut BTreeMap<String, String> {
        if kind == "session" {
            &mut self.session_storage
        } else {
            &mut self.local_storage
        }
    }
}

fn opt_id(id: Option<NodeId>) -> Value {
    match id {
        Some(n) => json!(n.0),
        None => Value::Null,
    }
}

fn req_u32(v: &Value, key: &str) -> Result<u32, String> {
    v[key]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("missing u32 field {key:?}"))
}

fn req_str<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v[key]
        .as_str()
        .ok_or_else(|| format!("missing string field {key:?}"))
}

fn f32_arg(v: &Value, key: &str) -> f32 {
    v[key].as_f64().unwrap_or(0.0) as f32
}

#[derive(Deserialize)]
struct RawFetchReq {
    method: String,
    url: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: String,
}

fn parse_fetch_req(id: u32, arg: &Value) -> Result<PendingFetch, String> {
    let raw: RawFetchReq = serde_json::from_value(arg.clone()).map_err(|e| e.to_string())?;
    Ok(PendingFetch {
        id,
        method: raw.method,
        url: raw.url,
        headers: raw.headers,
        body: raw.body,
    })
}

fn parse_accept_language(header: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in header.split(',') {
        let lang = part.split(';').next().unwrap_or("").trim();
        if !lang.is_empty() {
            out.push(lang.to_owned());
        }
    }
    if out.is_empty() {
        out.push("en-US".into());
    }
    out
}

fn parse_sec_ch_ua(header: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for part in header.split(',') {
        let mut pieces = part.split(';');
        let brand = pieces
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .to_owned();
        let version = pieces
            .find_map(|p| {
                let p = p.trim();
                p.strip_prefix("v=").map(|v| v.trim_matches('"').to_owned())
            })
            .unwrap_or_default();
        if !brand.is_empty() {
            out.push(json!({ "brand": brand, "version": version }));
        }
    }
    out
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    match cleaned.len() % 4 {
        0 => {}
        2 => cleaned.extend_from_slice(b"=="),
        3 => cleaned.push(b'='),
        _ => return Err("InvalidCharacterError: invalid base64 length".into()),
    }
    let val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("InvalidCharacterError: invalid base64 byte".into()),
        }
    };
    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    for chunk in cleaned.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}
