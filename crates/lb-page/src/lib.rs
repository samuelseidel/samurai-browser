//! Browsing context: navigation, HTML5 parsing, `<script>` execution, HTML
//! event loop (microtasks, timers, async `fetch`/`XHR`, dynamic script chunks).

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Method;
use lb_ax::{AxSnapshot, SnapshotOptions};
use lb_dom::{Document, NodeId};
use lb_js::{DefaultEngine, JsEngine, JsError, JsValue, Realm};
use lb_layout::{LayoutEngine, LayoutRect};
use lb_net::fetch::{NetContext, Request, Response};
use lb_paint::wireframe::{WireframeOptions, render_wireframe_png};
use lb_persona::Persona;
use lb_webapi::{BOOTSTRAP_FN, ConsoleMessage, FetchOutcome, PendingFetch, WebRuntime};
use serde_json::json;
use url::Url;

/// Errors returned while loading or running a page.
#[derive(Debug, thiserror::Error)]
pub enum PageError {
    #[error("network: {0}")]
    Net(#[from] lb_net::NetError),
    #[error("js: {0}")]
    Js(#[from] JsError),
}

/// Configuration for [`navigate`] / [`Page::goto`].
#[derive(Debug, Clone)]
pub struct PageOptions {
    /// Execute `<script>` tags and run the JS event loop (default `true`).
    pub execute_scripts: bool,
    /// Extra time to keep pumping the event loop after `load` settles.
    pub wait_after_load: Duration,
    /// Hard upper bound on total event loop wall time.
    pub max_event_loop_time: Duration,
    /// Hard cap on timer firings to prevent infinite `setInterval` hangs.
    pub max_timer_ticks: usize,
    /// Soft V8 heap limit per isolate.
    pub heap_limit_bytes: usize,
    /// Optional JS expression evaluated after `load` and event loop settle.
    pub eval_after_load: Option<String>,
    /// Skip known third-party analytics, ad, and consent-tracker hosts to speed up crawls.
    pub block_trackers: bool,
}

impl Default for PageOptions {
    fn default() -> Self {
        Self {
            execute_scripts: true,
            wait_after_load: Duration::ZERO,
            max_event_loop_time: Duration::from_secs(10),
            max_timer_ticks: 500,
            heap_limit_bytes: 128 * 1024 * 1024,
            eval_after_load: None,
            block_trackers: false,
        }
    }
}

/// Result of navigating to a URL.
#[derive(Debug)]
pub struct PageResult {
    pub response: Response,
    pub document: Document,
    pub final_url: Url,
    pub eval_result: Option<Result<JsValue, JsError>>,
    pub console: Vec<ConsoleMessage>,
    pub script_errors: Vec<String>,
    pub scripts_executed: usize,
    pub fetches_completed: usize,
}

/// Live browsing context holding the current DOM and JS realm.
///
/// Used both for one-shot [`navigate`] and interactive CDP sessions (`lb-cdp`).
pub struct Page {
    pub document: Rc<RefCell<Document>>,
    pub final_url: Url,
    pub response: Option<Response>,
    pub console: Vec<ConsoleMessage>,
    pub script_errors: Vec<String>,
    pub scripts_executed: usize,
    pub fetches_completed: usize,
    realm: Option<<DefaultEngine as JsEngine>::Realm>,
    runtime: Option<Rc<RefCell<WebRuntime>>>,
    executed_scripts: HashSet<NodeId>,
    history: Vec<Url>,
    layout: LayoutEngine,
    init_scripts: Vec<String>,
    pending_storage: Option<(BTreeMap<String, String>, BTreeMap<String, String>)>,
}

impl Page {
    /// Create a blank page (`about:blank`).
    pub fn blank() -> Self {
        Self {
            document: Rc::new(RefCell::new(Document::parse_html(
                "<!DOCTYPE html><html><head></head><body></body></html>",
            ))),
            final_url: Url::parse("about:blank").expect("valid about:blank url"),
            response: None,
            console: Vec::new(),
            script_errors: Vec::new(),
            scripts_executed: 0,
            fetches_completed: 0,
            realm: None,
            runtime: None,
            executed_scripts: HashSet::new(),
            history: Vec::new(),
            layout: LayoutEngine::new(),
            init_scripts: Vec::new(),
            pending_storage: None,
        }
    }

    /// Register a JavaScript snippet to execute on every new document before page
    /// scripts run (used by CDP `Page.addScriptToEvaluateOnNewDocument`).
    pub fn add_init_script(&mut self, source: String) {
        self.init_scripts.push(source);
    }

    /// Export `(localStorage, sessionStorage)` maps from this page.
    pub fn export_storage(&self) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
        if let Some(rt) = &self.runtime {
            let b = rt.borrow();
            (b.local_storage.clone(), b.session_storage.clone())
        } else if let Some((l, s)) = &self.pending_storage {
            (l.clone(), s.clone())
        } else {
            (BTreeMap::new(), BTreeMap::new())
        }
    }

    /// Import `(localStorage, sessionStorage)` into the live realm (or stage for next navigation).
    pub fn import_storage(
        &mut self,
        local: BTreeMap<String, String>,
        session: BTreeMap<String, String>,
    ) {
        if let Some(rt) = &self.runtime {
            let mut b = rt.borrow_mut();
            b.local_storage = local.clone();
            b.session_storage = session.clone();
        }
        self.pending_storage = Some((local, session));
    }

    /// Navigate this page to `url`, executing scripts and driving the event
    /// loop according to `opts`. Keeps the live realm open for subsequent
    /// [`Page::evaluate`] or DOM inspection calls.
    pub async fn goto(
        &mut self,
        net: &mut NetContext,
        url: Url,
        opts: &PageOptions,
    ) -> Result<(), PageError> {
        // Preserve in-memory storage across same-session navigations.
        let carry_storage = self.export_storage();
        if self.final_url.as_str() != "about:blank" {
            self.history.push(self.final_url.clone());
        }
        // Drop any previous realm before creating the next one.
        self.realm = None;
        self.runtime = None;
        self.layout.clear();
        self.console.clear();
        self.script_errors.clear();
        self.scripts_executed = 0;
        self.fetches_completed = 0;
        self.executed_scripts.clear();

        let resp = lb_net::fetch(net, Request::get(url)).await?;
        let final_url = resp.final_url.clone();
        let is_html = response_is_html(&resp);
        let body_str = String::from_utf8_lossy(&resp.body);
        let doc = if is_html {
            Document::parse_html(&body_str)
        } else {
            Document::new()
        };

        self.document = Rc::new(RefCell::new(doc));
        self.final_url = final_url.clone();
        self.response = Some(resp);

        if !opts.execute_scripts || !is_html || !lb_js::HAS_JS_ENGINE {
            self.pending_storage = Some(carry_storage);
            return Ok(());
        }

        self.boot_realm_and_run(net, final_url, carry_storage, opts)
            .await
    }

    /// Replace the page HTML directly (used by CDP `Page.setContent` and session
    /// checkpoint restore) and boot the JS realm.
    pub async fn set_content(
        &mut self,
        net: &mut NetContext,
        url: Url,
        html: &str,
        opts: &PageOptions,
    ) -> Result<(), PageError> {
        let carry_storage = self.export_storage();
        self.realm = None;
        self.runtime = None;
        self.layout.clear();
        self.console.clear();
        self.script_errors.clear();
        self.scripts_executed = 0;
        self.fetches_completed = 0;
        self.executed_scripts.clear();

        self.document = Rc::new(RefCell::new(Document::parse_html(html)));
        self.final_url = url.clone();
        if !opts.execute_scripts || !lb_js::HAS_JS_ENGINE {
            self.pending_storage = Some(carry_storage);
            return Ok(());
        }
        self.boot_realm_and_run(net, url, carry_storage, opts).await
    }

    async fn boot_realm_and_run(
        &mut self,
        net: &mut NetContext,
        final_url: Url,
        carry_storage: (BTreeMap<String, String>, BTreeMap<String, String>),
        opts: &PageOptions,
    ) -> Result<(), PageError> {
        // Build/reuse cached startup snapshot and spin up a fresh V8 realm.
        let mut engine = make_engine(opts.heap_limit_bytes)?;
        let mut realm = engine.new_realm();

        let init_cookies = net.cookies.header_for(&final_url);
        let mut rt_inner = WebRuntime::new(
            Rc::clone(&self.document),
            Arc::clone(&net.persona),
            final_url.clone(),
            init_cookies.as_deref(),
        );
        rt_inner.local_storage = carry_storage.0;
        rt_inner.session_storage = carry_storage.1;
        let runtime = Rc::new(RefCell::new(rt_inner));

        let cfg_json = runtime.borrow().bootstrap_config_json();
        realm.bootstrap_host(
            Rc::clone(&runtime) as Rc<RefCell<dyn lb_js::HostHandler>>,
            BOOTSTRAP_FN,
            &cfg_json,
        )?;

        // Run any registered pre-document init scripts (CDP `addScriptToEvaluateOnNewDocument`).
        for script in &self.init_scripts {
            if let Err(e) = realm.evaluate(script, "samurai://init-script") {
                self.script_errors.push(e.message);
            }
        }

        // Collect initial `<script>` elements in document order and prefetch
        // external `<script src>` in parallel (bounded concurrency) before
        // executing them strictly in document order.
        let initial_scripts = collect_document_scripts(&self.document.borrow());
        let prefetch_jobs = collect_prefetch_jobs(
            net,
            &self.document.borrow(),
            &final_url,
            &initial_scripts,
            opts.block_trackers,
        );
        let prefetched = prefetch_external_scripts(net, &final_url, prefetch_jobs).await;
        let mut defer_scripts = Vec::new();

        for script_id in initial_scripts {
            let (is_defer, runnable) = classify_script(&self.document.borrow(), script_id);
            if !runnable {
                continue;
            }
            if is_defer {
                defer_scripts.push(script_id);
            } else {
                self.run_script_node(
                    net,
                    &mut realm,
                    &runtime,
                    script_id,
                    Some(&prefetched),
                    opts.block_trackers,
                )
                .await;
            }
        }

        for script_id in defer_scripts {
            self.run_script_node(
                net,
                &mut realm,
                &runtime,
                script_id,
                Some(&prefetched),
                opts.block_trackers,
            )
            .await;
        }

        // Fire DOMContentLoaded and load events.
        if let Err(e) = realm.dispatch_event("lifecycle.domContentLoaded", "{}") {
            self.script_errors.push(e.message);
        }
        realm.perform_microtask_checkpoint();

        if let Err(e) = realm.dispatch_event("lifecycle.load", "{}") {
            self.script_errors.push(e.message);
        }
        realm.perform_microtask_checkpoint();

        // Pump the event loop until idle or budget exceeded.
        self.pump_event_loop(net, &mut realm, &runtime, opts).await;

        // Sync JS `document.cookie` writes back into `net.cookies`.
        {
            let rt = runtime.borrow();
            if !rt.set_cookie_headers.is_empty() {
                net.cookies.store_response(&rt.url, &rt.set_cookie_headers);
            }
            self.console = rt.console.clone();
            self.final_url = rt.url.clone();
        }

        runtime.borrow_mut().clear_caches();
        realm.low_memory_notification();
        self.realm = Some(realm);
        self.runtime = Some(runtime);
        Ok(())
    }

    /// Evaluate arbitrary JavaScript inside the live page realm (used by
    /// `--eval` and CDP `Runtime.evaluate`).
    pub async fn evaluate(
        &mut self,
        net: &mut NetContext,
        source: &str,
        url: &str,
        pump_ms: u64,
    ) -> Result<JsValue, PageError> {
        let Some(mut realm) = self.realm.take() else {
            return Err(PageError::Js(JsError::new(
                "no active JS realm (navigate to an HTML page with JS enabled first)",
            )));
        };
        let Some(runtime) = self.runtime.clone() else {
            self.realm = Some(realm);
            return Err(PageError::Js(JsError::new("no active WebRuntime")));
        };
        let res = realm.evaluate(source, url);
        realm.perform_microtask_checkpoint();
        if pump_ms > 0 {
            let opts = PageOptions {
                wait_after_load: Duration::from_millis(pump_ms),
                max_event_loop_time: Duration::from_millis(pump_ms.max(1000)),
                ..PageOptions::default()
            };
            self.pump_event_loop(net, &mut realm, &runtime, &opts).await;
        }
        self.console = runtime.borrow().console.clone();
        self.realm = Some(realm);
        res.map_err(PageError::Js)
    }

    /// Serialize current live DOM as HTML5.
    pub fn html(&self) -> String {
        self.document.borrow().to_html()
    }

    /// Extract visible text from current live DOM.
    pub fn text(&self) -> String {
        self.document.borrow().to_text()
    }

    /// Capture an agent-native accessibility snapshot (`@e1..@eN` refs, Markdown,
    /// hidden-text sanitizer, JSON-LD, and human-gate detection).
    pub fn snapshot(&mut self, persona: &Persona, opts: &SnapshotOptions) -> AxSnapshot {
        let doc = self.document.borrow();
        AxSnapshot::capture(
            &doc,
            persona,
            &mut self.layout,
            self.final_url.as_str(),
            opts,
        )
    }

    /// Render a lightweight wireframe / Set-of-Marks PNG of the current page.
    pub fn capture_wireframe_png(
        &mut self,
        persona: &Persona,
        snap_opts: &SnapshotOptions,
        wf_opts: &WireframeOptions,
    ) -> Result<(Vec<u8>, AxSnapshot), String> {
        let doc = self.document.borrow();
        let snap = AxSnapshot::capture(
            &doc,
            persona,
            &mut self.layout,
            self.final_url.as_str(),
            snap_opts,
        );
        let png = render_wireframe_png(&doc, persona, &mut self.layout, &snap, wf_opts)?;
        Ok((png, snap))
    }

    /// Compute layout box for a single DOM node (powers CDP `DOM.getBoxModel`).
    pub fn box_of(&mut self, persona: &Persona, node_id: NodeId) -> LayoutRect {
        let doc = self.document.borrow();
        self.layout.rect_of(&doc, persona, node_id)
    }

    /// Dispatch a real DOM click on `node_id`, pump triggered scripts/fetches, and
    /// follow any resulting `<a href>` or `<form>` navigation.
    pub async fn click(
        &mut self,
        net: &mut NetContext,
        node_id: NodeId,
        opts: &PageOptions,
    ) -> Result<(), PageError> {
        self.dispatch_action(
            net,
            "action.click",
            &json!({ "id": node_id.0 }).to_string(),
            opts,
        )
        .await
    }

    /// Hit-test `(x, y)` via `lb-layout` and dispatch a click on the target element
    /// (powers CDP `Input.dispatchMouseEvent`).
    pub async fn click_at(
        &mut self,
        net: &mut NetContext,
        x: f32,
        y: f32,
        opts: &PageOptions,
    ) -> Result<Option<NodeId>, PageError> {
        let hit = {
            let doc = self.document.borrow();
            self.layout.element_from_point(&doc, &net.persona, x, y)
        };
        if let Some(id) = hit {
            self.click(net, id, opts).await?;
        }
        Ok(hit)
    }

    /// Fill an input or textarea element and fire `input` + `change` events.
    pub async fn fill(
        &mut self,
        net: &mut NetContext,
        node_id: NodeId,
        value: &str,
        opts: &PageOptions,
    ) -> Result<(), PageError> {
        self.dispatch_action(
            net,
            "action.fill",
            &json!({ "id": node_id.0, "value": value }).to_string(),
            opts,
        )
        .await
    }

    /// Select an option on a `<select>` element by value or label text.
    pub async fn select(
        &mut self,
        net: &mut NetContext,
        node_id: NodeId,
        value: &str,
        opts: &PageOptions,
    ) -> Result<(), PageError> {
        self.dispatch_action(
            net,
            "action.select",
            &json!({ "id": node_id.0, "value": value }).to_string(),
            opts,
        )
        .await
    }

    /// Dispatch keyboard events (`keydown`, `keypress`, `keyup`) on the active element.
    pub async fn press_key(
        &mut self,
        net: &mut NetContext,
        key: &str,
        opts: &PageOptions,
    ) -> Result<(), PageError> {
        self.dispatch_action(
            net,
            "action.press",
            &json!({ "key": key }).to_string(),
            opts,
        )
        .await
    }

    /// Scroll the viewport by `(dx, dy)` and dispatch `scroll`.
    pub async fn scroll(
        &mut self,
        net: &mut NetContext,
        dx: f64,
        dy: f64,
        opts: &PageOptions,
    ) -> Result<(), PageError> {
        self.dispatch_action(
            net,
            "action.scroll",
            &json!({ "dx": dx, "dy": dy }).to_string(),
            opts,
        )
        .await
    }

    /// Navigate back to the previous URL in this page's history stack.
    pub async fn go_back(
        &mut self,
        net: &mut NetContext,
        opts: &PageOptions,
    ) -> Result<bool, PageError> {
        let Some(prev) = self.history.pop() else {
            return Ok(false);
        };
        // Temporarily reset final_url so `goto` doesn't push current URL back as a duplicate loop.
        self.final_url = Url::parse("about:blank").expect("valid url");
        self.goto(net, prev, opts).await?;
        Ok(true)
    }

    async fn dispatch_action(
        &mut self,
        net: &mut NetContext,
        kind: &str,
        payload: &str,
        opts: &PageOptions,
    ) -> Result<(), PageError> {
        let pending_nav =
            if let (Some(mut realm), Some(runtime)) = (self.realm.take(), self.runtime.clone()) {
                if let Err(e) = realm.dispatch_event(kind, payload) {
                    self.script_errors.push(e.message);
                }
                realm.perform_microtask_checkpoint();
                self.pump_event_loop(net, &mut realm, &runtime, opts).await;
                let nav = {
                    let mut rt = runtime.borrow_mut();
                    if !rt.set_cookie_headers.is_empty() {
                        let hdrs = std::mem::take(&mut rt.set_cookie_headers);
                        net.cookies.store_response(&rt.url, &hdrs);
                    }
                    self.console = rt.console.clone();
                    self.final_url = rt.url.clone();
                    rt.pending_navigation.take()
                };
                self.realm = Some(realm);
                nav
            } else {
                None
            };

        if let Some(next_str) = pending_nav
            && let Ok(next_url) = self.final_url.join(&next_str)
            && matches!(next_url.scheme(), "http" | "https")
        {
            self.goto(net, next_url, opts).await?;
        }
        Ok(())
    }

    async fn run_script_node(
        &mut self,
        net: &mut NetContext,
        realm: &mut <DefaultEngine as JsEngine>::Realm,
        runtime: &Rc<RefCell<WebRuntime>>,
        script_id: NodeId,
        prefetched: Option<&HashMap<NodeId, Result<Response, String>>>,
        block_trackers: bool,
    ) {
        if !self.executed_scripts.insert(script_id) {
            return;
        }
        let (src_attr, inline_code) = {
            let doc = self.document.borrow();
            let src = doc.get_attribute(script_id, "src").map(ToOwned::to_owned);
            let inline = doc.text_content(script_id);
            (src, inline)
        };

        let (code, script_url, is_external) = if let Some(src) = src_attr {
            if src.trim().is_empty() {
                return;
            }
            let base = runtime.borrow().url.clone();
            let Ok(resolved) = base.join(src.trim()) else {
                return;
            };
            if should_skip_script(
                &self.document.borrow(),
                script_id,
                &resolved,
                &base,
                block_trackers,
            ) {
                return;
            }
            let fetched = if let Some(Some(cached)) = prefetched.map(|m| m.get(&script_id)) {
                cached.clone()
            } else {
                let mut req = Request::get(resolved.clone());
                req.headers
                    .push(("Referer".into(), base.as_str().to_owned()));
                req.headers.push(("Sec-Fetch-Dest".into(), "script".into()));
                req.headers
                    .push(("Sec-Fetch-Mode".into(), "no-cors".into()));
                match tokio::time::timeout(Duration::from_millis(2500), lb_net::fetch(net, req))
                    .await
                {
                    Ok(Ok(r)) => Ok(r),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => Err("script fetch timed out".into()),
                }
            };
            match fetched {
                Ok(resp) if resp.status.is_success() => {
                    self.fetches_completed += 1;
                    sync_cookies_into_runtime(net, runtime);
                    (
                        String::from_utf8_lossy(&resp.body).into_owned(),
                        resp.final_url.as_str().to_owned(),
                        true,
                    )
                }
                Ok(resp) => {
                    self.script_errors.push(format!(
                        "script {} returned HTTP {}",
                        resolved,
                        resp.status.as_u16()
                    ));
                    let _ = realm.dispatch_event(
                        "script.fireEvent",
                        &json!({ "id": script_id.0, "event": "error" }).to_string(),
                    );
                    return;
                }
                Err(e) => {
                    self.script_errors
                        .push(format!("script {} failed: {e}", resolved));
                    let _ = realm.dispatch_event(
                        "script.fireEvent",
                        &json!({ "id": script_id.0, "event": "error" }).to_string(),
                    );
                    return;
                }
            }
        } else {
            if inline_code.trim().is_empty() {
                return;
            }
            (inline_code, runtime.borrow().url.as_str().to_owned(), false)
        };

        let _ = realm.dispatch_event(
            "script.setCurrent",
            &json!({ "id": script_id.0 }).to_string(),
        );
        self.scripts_executed += 1;
        if let Err(e) = realm.evaluate(&code, &script_url) {
            tracing::debug!(url = %script_url, error = %e.message, "script error");
            self.script_errors.push(e.message);
        }
        let _ = realm.dispatch_event("script.setCurrent", &json!({ "id": null }).to_string());
        realm.perform_microtask_checkpoint();

        if is_external {
            let _ = realm.dispatch_event(
                "script.fireEvent",
                &json!({ "id": script_id.0, "event": "load" }).to_string(),
            );
            realm.perform_microtask_checkpoint();
        }
    }

    async fn pump_event_loop(
        &mut self,
        net: &mut NetContext,
        realm: &mut <DefaultEngine as JsEngine>::Realm,
        runtime: &Rc<RefCell<WebRuntime>>,
        opts: &PageOptions,
    ) {
        let start = Instant::now();
        let deadline = start + opts.max_event_loop_time;
        let wait_until = start + opts.wait_after_load;
        let mut timer_ticks = 0usize;
        let mut idle_timer_ticks = 0usize;
        let mut last_dom_ver = self.document.borrow().mutation_version;
        let mut last_activity = Instant::now();

        loop {
            if Instant::now() >= deadline {
                break;
            }

            let mut did_work = false;

            // 1. Prefetch & execute dynamically injected `<script>` tags (SPA chunks) concurrently.
            let dyn_scripts: Vec<NodeId> = {
                let mut rt = runtime.borrow_mut();
                rt.pending_dynamic_scripts.drain(..).collect()
            };
            if !dyn_scripts.is_empty() {
                let base_url = runtime.borrow().url.clone();
                let jobs = collect_prefetch_jobs(
                    net,
                    &self.document.borrow(),
                    &base_url,
                    &dyn_scripts,
                    opts.block_trackers,
                );
                let prefetched = prefetch_external_scripts(net, &base_url, jobs).await;
                for script_id in dyn_scripts {
                    let (_, runnable) = classify_script(&self.document.borrow(), script_id);
                    if runnable {
                        self.run_script_node(
                            net,
                            realm,
                            runtime,
                            script_id,
                            Some(&prefetched),
                            opts.block_trackers,
                        )
                        .await;
                        did_work = true;
                        last_activity = Instant::now();
                        idle_timer_ticks = 0;
                    }
                    if Instant::now() >= deadline {
                        return;
                    }
                }
            }

            // 2. Drive all queued JS `fetch()` / async `XMLHttpRequest` calls concurrently over `lb-net`.
            let fetch_batch: Vec<PendingFetch> = {
                let mut rt = runtime.borrow_mut();
                rt.pending_fetches.drain(..).collect()
            };
            if !fetch_batch.is_empty() {
                did_work = true;
                let outcomes =
                    execute_subfetches_parallel(net, runtime, fetch_batch, opts.block_trackers)
                        .await;
                for outcome in outcomes {
                    self.fetches_completed += 1;
                    let payload = serde_json::to_string(&outcome).unwrap_or_else(|_| "{}".into());
                    if let Err(e) = realm.dispatch_event("net.fetchResolve", &payload) {
                        self.script_errors.push(e.message);
                    }
                    realm.perform_microtask_checkpoint();
                    if Instant::now() >= deadline {
                        return;
                    }
                }
                last_activity = Instant::now();
                idle_timer_ticks = 0;
            }

            // 3. Fire all due timers.
            while timer_ticks < opts.max_timer_ticks {
                let timer_id = runtime.borrow_mut().pop_due_timer(Instant::now());
                let Some(timer_id) = timer_id else {
                    break;
                };
                timer_ticks += 1;
                did_work = true;
                let dom_before = self.document.borrow().mutation_version;
                let net_before = {
                    let rt = runtime.borrow();
                    (rt.pending_fetches.len(), rt.pending_dynamic_scripts.len())
                };
                if let Err(e) =
                    realm.dispatch_event("timer.fire", &json!({ "id": timer_id }).to_string())
                {
                    self.script_errors.push(e.message);
                }
                realm.perform_microtask_checkpoint();
                let dom_after = self.document.borrow().mutation_version;
                let net_after = {
                    let rt = runtime.borrow();
                    (rt.pending_fetches.len(), rt.pending_dynamic_scripts.len())
                };
                if dom_after != dom_before || net_after != net_before {
                    last_activity = Instant::now();
                    idle_timer_ticks = 0;
                } else {
                    idle_timer_ticks += 1;
                }
                if Instant::now() >= deadline {
                    return;
                }
            }

            let cur_dom_ver = self.document.borrow().mutation_version;
            if cur_dom_ver != last_dom_ver {
                last_dom_ver = cur_dom_ver;
                last_activity = Instant::now();
                idle_timer_ticks = 0;
            }

            if did_work {
                continue;
            }

            // 4. Decide whether to wait for an upcoming short one-shot timer or `wait_after_load`.
            let now = Instant::now();
            let next_oneshot = runtime.borrow().next_timer_due(false);
            let next_any = runtime.borrow().next_timer_due(true);

            // Wait for immediate hydration timers (<= 120 ms) while network/DOM activity
            // is still fresh (< 300 ms) and we haven't spun on no-op heartbeat timers,
            // OR honor an explicit `--wait-ms` window.
            let target_wake = if now < wait_until {
                Some(
                    next_any
                        .map_or(wait_until, |t| t.min(wait_until))
                        .min(deadline),
                )
            } else if let Some(due) = next_oneshot {
                if due <= now + Duration::from_millis(120)
                    && idle_timer_ticks < 3
                    && now.duration_since(last_activity) < Duration::from_millis(300)
                    && timer_ticks < opts.max_timer_ticks
                {
                    Some(due.min(deadline))
                } else {
                    None
                }
            } else {
                None
            };

            match target_wake {
                Some(until) if until > now => {
                    tokio::time::sleep(until - now).await;
                }
                Some(_) => {
                    tokio::task::yield_now().await;
                }
                None => break,
            }
        }
    }
}

/// One-shot navigation convenience function: fetch `url`, parse HTML, execute
/// scripts & event loop, and return the final [`PageResult`].
pub async fn navigate(
    net: &mut NetContext,
    url: Url,
    opts: PageOptions,
) -> Result<PageResult, PageError> {
    let mut page = Page::blank();
    page.goto(net, url, &opts).await?;
    let eval_result = if let Some(expr) = &opts.eval_after_load {
        if lb_js::HAS_JS_ENGINE && opts.execute_scripts {
            Some(
                page.evaluate(net, expr, "samurai://eval", 0)
                    .await
                    .map_err(|e| match e {
                        PageError::Js(j) => j,
                        PageError::Net(n) => JsError::new(n.to_string()),
                    }),
            )
        } else {
            None
        }
    } else {
        None
    };

    // Drop realm & runtime so we can unwrap the `Document` cleanly without cloning.
    page.realm = None;
    page.runtime = None;
    let document = Rc::try_unwrap(page.document)
        .map(RefCell::into_inner)
        .unwrap_or_else(|rc| rc.borrow().clone());

    Ok(PageResult {
        response: page.response.expect("goto populates response"),
        document,
        final_url: page.final_url,
        eval_result,
        console: page.console,
        script_errors: page.script_errors,
        scripts_executed: page.scripts_executed,
        fetches_completed: page.fetches_completed,
    })
}

fn make_engine(heap_limit: usize) -> Result<DefaultEngine, PageError> {
    #[cfg(feature = "chrome")]
    {
        let snap = lb_webapi::runtime_snapshot()?;
        let mut engine = lb_js::v8_engine::V8Engine::with_snapshot(snap);
        engine.set_heap_limit(heap_limit);
        Ok(engine)
    }
    #[cfg(all(not(feature = "chrome"), feature = "firefox"))]
    {
        let mut engine = lb_js::firefox_stub::FirefoxStubEngine::new();
        engine.set_heap_limit(heap_limit);
        Ok(engine)
    }
}

fn response_is_html(resp: &Response) -> bool {
    match resp.header("content-type") {
        Some(ct) => {
            let lower = ct.to_ascii_lowercase();
            lower.contains("text/html") || lower.contains("application/xhtml")
        }
        None => {
            let prefix = String::from_utf8_lossy(&resp.body[..resp.body.len().min(512)]);
            let trimmed = prefix.trim_start().to_ascii_lowercase();
            trimmed.starts_with("<!doctype html")
                || trimmed.starts_with("<html")
                || trimmed.starts_with("<head")
                || trimmed.starts_with("<body")
        }
    }
}

fn collect_document_scripts(doc: &Document) -> Vec<NodeId> {
    doc.get_elements_by_tag_name(doc.root(), "script")
}

/// Returns `(is_defer, should_execute)`.
fn classify_script(doc: &Document, id: NodeId) -> (bool, bool) {
    let is_defer = doc.has_attribute(id, "defer");
    let ty = doc
        .get_attribute(id, "type")
        .map(|s| s.trim().to_ascii_lowercase());
    let runnable = match ty.as_deref() {
        None | Some("") => true,
        Some(
            "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "module",
        ) => true,
        Some(_) => false,
    };
    (is_defer, runnable)
}

fn collect_prefetch_jobs(
    net: &NetContext,
    doc: &Document,
    base_url: &Url,
    scripts: &[NodeId],
    block_trackers: bool,
) -> Vec<(NodeId, Url, Option<String>)> {
    let mut jobs = Vec::new();
    for &id in scripts {
        let (_, runnable) = classify_script(doc, id);
        if !runnable {
            continue;
        }
        let Some(src) = doc.get_attribute(id, "src") else {
            continue;
        };
        if src.trim().is_empty() {
            continue;
        }
        let Ok(resolved) = base_url.join(src.trim()) else {
            continue;
        };
        if should_skip_script(doc, id, &resolved, base_url, block_trackers) {
            continue;
        }
        let cookie_hdr = net.cookies.header_for(&resolved);
        jobs.push((id, resolved, cookie_hdr));
    }
    jobs
}

async fn prefetch_external_scripts(
    net: &mut NetContext,
    base_url: &Url,
    jobs: Vec<(NodeId, Url, Option<String>)>,
) -> HashMap<NodeId, Result<Response, String>> {
    if jobs.is_empty() {
        return HashMap::new();
    }

    let sem = Arc::new(tokio::sync::Semaphore::new(12));
    let mut handles = Vec::with_capacity(jobs.len());
    for (id, url, cookie_hdr) in jobs {
        let sub_res = net.fork_subcontext().map_err(|e| e.to_string());
        let base_str = base_url.as_str().to_owned();
        let sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            let out = match sub_res {
                Ok(mut sub) => {
                    let mut req = Request::get(url);
                    req.headers.push(("Referer".into(), base_str));
                    req.headers.push(("Sec-Fetch-Dest".into(), "script".into()));
                    req.headers
                        .push(("Sec-Fetch-Mode".into(), "no-cors".into()));
                    if let Some(c) = cookie_hdr {
                        req.headers.push(("Cookie".into(), c));
                    }
                    match tokio::time::timeout(
                        Duration::from_millis(1800),
                        lb_net::fetch(&mut sub, req),
                    )
                    .await
                    {
                        Ok(Ok(r)) => Ok(r),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(_) => Err("script prefetch timed out".into()),
                    }
                }
                Err(e) => Err(e),
            };
            (id, out)
        }));
    }

    let mut map = HashMap::with_capacity(handles.len());
    for h in handles {
        if let Ok((id, res)) = h.await {
            if let Ok(ref resp) = res {
                let set_cookies: Vec<String> = resp
                    .headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                    .map(|(_, v)| v.clone())
                    .collect();
                if !set_cookies.is_empty() {
                    net.cookies.store_response(&resp.final_url, &set_cookies);
                }
            }
            map.insert(id, res);
        }
    }
    map
}

fn should_skip_script(
    _doc: &Document,
    _id: NodeId,
    resolved: &Url,
    _base_url: &Url,
    block_trackers: bool,
) -> bool {
    block_trackers && is_tracker_url(resolved)
}

fn is_tracker_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let h = host.to_ascii_lowercase();
    const TRACKER_SUFFIXES: &[&str] = &[
        "googletagmanager.com",
        "google-analytics.com",
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "connect.facebook.net",
        "facebook.com",
        "hotjar.com",
        "clarity.ms",
        "sentry.io",
        "datadoghq.com",
        "cookiebot.com",
        "onetrust.com",
        "cookielaw.org",
        "didomi.io",
        "usercentrics.eu",
        "consentmanager.net",
        "sourcepoint.com",
        "privacy-mgmt.com",
        "criteo.com",
        "criteo.net",
        "taboola.com",
        "outbrain.com",
        "adnxs.com",
        "adition.com",
        "adform.net",
        "pubmatic.com",
        "rubiconproject.com",
        "openx.net",
        "casalemedia.com",
        "smartadserver.com",
        "yieldlove.com",
        "amazon-adsystem.com",
        "tiktok.com",
        "snap.licdn.com",
        "licdn.com",
        "bat.bing.com",
        "mc.yandex.ru",
        "gemius.pl",
        "ssp.seznam.cz",
        "plausible.io",
        "amplitude.com",
        "mixpanel.com",
        "segment.com",
        "newrelic.com",
        "nr-data.net",
        "quantserve.com",
        "scorecardresearch.com",
        "chartbeat.com",
        "optimizely.com",
        "tealiumiq.com",
        "tiqcdn.com",
        "piano.io",
        "tinypass.com",
        "fullstory.com",
        "logrocket.com",
        "bugsnag.com",
        "rollbar.com",
        "hubspot.com",
        "intercom.io",
        "zendesk.com",
        "crisp.chat",
        "livechatinc.com",
    ];
    TRACKER_SUFFIXES
        .iter()
        .any(|s| h == *s || h.ends_with(&format!(".{s}")))
        || h.starts_with("ccm.")
        || h.starts_with("cmp.")
}

async fn execute_subfetches_parallel(
    net: &mut NetContext,
    runtime: &Rc<RefCell<WebRuntime>>,
    batch: Vec<PendingFetch>,
    block_trackers: bool,
) -> Vec<FetchOutcome> {
    let base = runtime.borrow().url.clone();
    let sem = Arc::new(tokio::sync::Semaphore::new(12));
    let mut slots: Vec<Option<FetchOutcome>> = vec![None; batch.len()];
    let mut handles = Vec::new();

    for (idx, pending) in batch.into_iter().enumerate() {
        let parsed = match base.join(&pending.url) {
            Ok(u) => u,
            Err(e) => {
                slots[idx] = Some(FetchOutcome {
                    id: pending.id,
                    status: 0,
                    status_text: String::new(),
                    headers: Vec::new(),
                    body: String::new(),
                    url: pending.url,
                    redirected: false,
                    error: Some(format!("invalid fetch url: {e}")),
                });
                continue;
            }
        };
        if block_trackers && is_tracker_url(&parsed) {
            slots[idx] = Some(FetchOutcome {
                id: pending.id,
                status: 204,
                status_text: "No Content".into(),
                headers: Vec::new(),
                body: String::new(),
                url: parsed.as_str().to_owned(),
                redirected: false,
                error: None,
            });
            continue;
        }
        let method = Method::from_bytes(pending.method.as_bytes()).unwrap_or(Method::GET);
        let mut headers = pending.headers;
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("referer"))
        {
            headers.push(("Referer".into(), base.as_str().to_owned()));
        }
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("sec-fetch-dest"))
        {
            headers.push(("Sec-Fetch-Dest".into(), "empty".into()));
        }
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            && let Some(c) = net.cookies.header_for(&parsed)
        {
            headers.push(("Cookie".into(), c));
        }
        let req = Request {
            method,
            url: parsed.clone(),
            headers,
            body: Bytes::from(pending.body),
        };
        let sub_res = net.fork_subcontext().map_err(|e| e.to_string());
        let sem = Arc::clone(&sem);
        let fetch_id = pending.id;
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            let resp_res = match sub_res {
                Ok(mut sub) => {
                    match tokio::time::timeout(Duration::from_secs(4), lb_net::fetch(&mut sub, req))
                        .await
                    {
                        Ok(Ok(r)) => Ok(r),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(_) => Err("fetch timed out".into()),
                    }
                }
                Err(e) => Err(e),
            };
            (idx, fetch_id, parsed, resp_res)
        }));
    }

    let mut any_cookies = false;
    for h in handles {
        if let Ok((idx, fetch_id, parsed, res)) = h.await {
            let outcome = match res {
                Ok(resp) => {
                    let set_cookies: Vec<String> = resp
                        .headers
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                        .map(|(_, v)| v.clone())
                        .collect();
                    if !set_cookies.is_empty() {
                        net.cookies.store_response(&resp.final_url, &set_cookies);
                        any_cookies = true;
                    }
                    let redirected = resp.final_url != parsed;
                    let status_text = resp.status.canonical_reason().unwrap_or("").to_owned();
                    FetchOutcome {
                        id: fetch_id,
                        status: resp.status.as_u16(),
                        status_text,
                        headers: resp.headers,
                        body: String::from_utf8_lossy(&resp.body).into_owned(),
                        url: resp.final_url.as_str().to_owned(),
                        redirected,
                        error: None,
                    }
                }
                Err(err) => FetchOutcome {
                    id: fetch_id,
                    status: 0,
                    status_text: String::new(),
                    headers: Vec::new(),
                    body: String::new(),
                    url: parsed.as_str().to_owned(),
                    redirected: false,
                    error: Some(err),
                },
            };
            slots[idx] = Some(outcome);
        }
    }
    if any_cookies {
        sync_cookies_into_runtime(net, runtime);
    }
    slots.into_iter().flatten().collect()
}

fn sync_cookies_into_runtime(net: &NetContext, runtime: &Rc<RefCell<WebRuntime>>) {
    let url = runtime.borrow().url.clone();
    if let Some(hdr) = net.cookies.header_for(&url) {
        let mut rt = runtime.borrow_mut();
        for pair in hdr.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                rt.cookies.insert(k.trim().to_owned(), v.trim().to_owned());
            }
        }
    }
}

#[cfg(all(test, feature = "chrome"))]
mod tests {
    use std::sync::Arc;

    use lb_net::ClientHelloProfile;
    use lb_persona::Persona;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    fn test_ctx() -> NetContext {
        let profile = ClientHelloProfile::load(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../profiles/tls/chrome_153_linux.json"
        ))
        .unwrap();
        NetContext::new(Arc::new(Persona::default_chrome()), Arc::new(profile)).unwrap()
    }

    async fn serve_spa() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.split_whitespace().nth(1).unwrap_or("/");
                    let (ct, body) = match path {
                        "/" => (
                            "text/html; charset=utf-8",
                            r#"<!DOCTYPE html>
<html>
<head><title>SPA Test</title></head>
<body>
  <div id="root">Loading...</div>
  <script type="application/json" id="seed">{"site":"samurai"}</script>
  <script src="/app.js"></script>
</body>
</html>"#,
                        ),
                        "/app.js" => (
                            "application/javascript",
                            r#"
const seed = JSON.parse(document.getElementById("seed").textContent);
document.addEventListener("DOMContentLoaded", () => {
  fetch("/api/listings")
    .then(r => r.json())
    .then(data => {
      setTimeout(() => {
        const root = document.getElementById("root");
        root.innerHTML = "";
        for (const item of data.items) {
          const card = document.createElement("article");
          card.className = "listing";
          card.dataset.id = item.id;
          card.textContent = seed.site + ":" + item.title;
          root.appendChild(card);
        }
        document.title = "Loaded " + data.items.length;
        // Inject a dynamic chunk script to test chunk loading
        const s = document.createElement("script");
        s.src = "/chunk.js";
        document.head.appendChild(s);
      }, 15);
    });
});
"#,
                        ),
                        "/api/listings" => (
                            "application/json",
                            r#"{"items":[{"id":"101","title":"Prague 2+kk"},{"id":"102","title":"Zurich Loft"}]}"#,
                        ),
                        "/chunk.js" => (
                            "application/javascript",
                            r#"
const badge = document.createElement("span");
badge.id = "chunk-ok";
badge.textContent = navigator.webdriver === false ? "clean-chrome" : "leaked";
document.body.appendChild(badge);
"#,
                        ),
                        _ => ("text/plain", "not found"),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://127.0.0.1:{}", addr.port())
    }

    #[tokio::test]
    async fn full_spa_fetch_timer_and_dynamic_chunk_hydration() {
        let base = serve_spa().await;
        let mut ctx = test_ctx();
        let res = navigate(
            &mut ctx,
            Url::parse(&format!("{base}/")).unwrap(),
            PageOptions::default(),
        )
        .await
        .unwrap();

        assert!(
            res.script_errors.is_empty(),
            "errors: {:?}",
            res.script_errors
        );
        assert_eq!(res.scripts_executed, 2);
        assert_eq!(res.fetches_completed, 3); // app.js + /api/listings + chunk.js
        assert_eq!(res.document.title(), "Loaded 2");

        let listings = res
            .document
            .query_selector_all(res.document.root(), "article.listing")
            .unwrap();
        assert_eq!(listings.len(), 2);
        assert_eq!(
            res.document.text_content(listings[0]),
            "samurai:Prague 2+kk"
        );
        assert_eq!(
            res.document.get_attribute(listings[1], "data-id"),
            Some("102")
        );

        let chunk = res.document.get_element_by_id("chunk-ok").unwrap();
        assert_eq!(res.document.text_content(chunk), "clean-chrome");
    }
}
