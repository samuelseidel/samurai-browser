//! JavaScript engine boundary.
//!
//! Everything above this crate (DOM bindings, Web APIs, event loop, CDP)
//! talks to [`JsEngine`] and [`Realm`]. Two backends implement them:
//! - `chrome` feature: V8 via the `v8` crate (pointer compression + startup snapshots)
//! - `firefox` feature: SpiderMonkey via Servo's `mozjs` crate (stub until M4b)
//!
//! A binary links exactly one backend, so the engine always matches the
//! browser family the persona claims.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use lb_persona::BrowserFamily;

#[cfg(all(feature = "chrome", feature = "firefox"))]
compile_error!("enable only one of the `chrome` / `firefox` features per binary");

#[cfg(feature = "chrome")]
pub mod v8_engine;

#[cfg(feature = "firefox")]
pub mod firefox_stub;

/// Family compiled into this binary, if any.
pub const COMPILED_FAMILY: Option<BrowserFamily> = if cfg!(feature = "chrome") {
    Some(BrowserFamily::Chrome)
} else if cfg!(feature = "firefox") {
    Some(BrowserFamily::Firefox)
} else {
    None
};

/// Whether a real JS execution backend is compiled into this build.
pub const HAS_JS_ENGINE: bool = cfg!(feature = "chrome");

/// Engine-neutral bridge invoked by JS Web API bindings to talk to the Rust
/// host (DOM arena, timers, network fetch/XHR, cookies, storage, console).
pub trait HostHandler {
    fn call(&mut self, op: &str, payload: &str) -> Result<String, String>;
}

/// Result of evaluating a script, engine-neutral.
#[derive(Debug, Clone, PartialEq)]
pub enum JsValue {
    Undefined,
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    /// Anything else, serialised to JSON by the engine.
    Json(String),
}

impl JsValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn to_display_string(&self) -> String {
        match self {
            Self::Undefined => "undefined".into(),
            Self::Null => "null".into(),
            Self::Bool(b) => b.to_string(),
            Self::Number(n) => n.to_string(),
            Self::String(s) => s.clone(),
            Self::Json(j) => j.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsError {
    pub message: String,
    pub stack: Option<String>,
}

impl JsError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            stack: None,
        }
    }
}

impl std::fmt::Display for JsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for JsError {}

/// One isolated JS world (a V8 context / SpiderMonkey realm) per frame,
/// plus isolated worlds for CDP utility scripts.
pub trait Realm {
    fn evaluate(&mut self, source: &str, url: &str) -> Result<JsValue, JsError>;
    /// Evaluate `source` with a hard wall-clock execution timeout (terminating
    /// runaway loops inside V8 when the timeout expires).
    fn evaluate_with_timeout(
        &mut self,
        source: &str,
        url: &str,
        _timeout: Duration,
    ) -> Result<JsValue, JsError> {
        self.evaluate(source, url)
    }
    /// Evaluate an ES module (`<script type="module">`) with a hard wall-clock
    /// timeout.
    fn evaluate_module_with_timeout(
        &mut self,
        source: &str,
        url: &str,
        timeout: Duration,
    ) -> Result<JsValue, JsError> {
        self.evaluate_with_timeout(source, url, timeout)
    }
    /// Run queued promise jobs until empty.
    fn perform_microtask_checkpoint(&mut self);
    /// Install the native host callback by invoking a one-shot global bootstrap
    /// function `bootstrap_fn(hostCall, configJson)` and deleting it from `globalThis`
    /// so no internal symbols leak into the page's main world.
    fn bootstrap_host(
        &mut self,
        handler: Rc<RefCell<dyn HostHandler>>,
        bootstrap_fn: &str,
        config_json: &str,
    ) -> Result<(), JsError>;
    /// Invoke a previously captured internal runtime dispatch callback (for
    /// timers, fetch resolutions, and lifecycle events) without polluting
    /// `globalThis`.
    fn dispatch_event(&mut self, kind: &str, payload: &str) -> Result<JsValue, JsError>;
    /// Invoke the internal dispatch callback with a hard wall-clock timeout.
    fn dispatch_event_with_timeout(
        &mut self,
        kind: &str,
        payload: &str,
        _timeout: Duration,
    ) -> Result<JsValue, JsError> {
        self.dispatch_event(kind, payload)
    }
    /// Hint the engine to collect garbage when idle.
    fn low_memory_notification(&mut self);
}

/// An engine factory (V8 / SpiderMonkey). Single-threaded: pinned to the
/// worker thread that owns its realms.
pub trait JsEngine {
    type Realm: Realm;

    fn family(&self) -> BrowserFamily;
    fn new_realm(&mut self) -> Self::Realm;
    /// Soft heap cap in bytes; the engine collects or aborts the page above it.
    fn set_heap_limit(&mut self, bytes: usize);
    /// Hint from the event loop when the page is idle.
    fn low_memory_notification(&mut self);
}

/// Compile a pure-JS runtime bootstrap script into an engine startup snapshot.
///
/// On `chrome` (V8), this produces a real V8 `StartupData` snapshot blob so
/// subsequent realm creations complete in a few milliseconds. On `firefox`
/// (stub), this returns an empty buffer.
pub fn build_startup_snapshot(bootstrap_js: &str) -> Result<Arc<[u8]>, JsError> {
    #[cfg(feature = "chrome")]
    {
        v8_engine::build_startup_snapshot(bootstrap_js)
    }
    #[cfg(all(not(feature = "chrome"), feature = "firefox"))]
    {
        let _ = bootstrap_js;
        Ok(Arc::from([] as [u8; 0]))
    }
    #[cfg(not(any(feature = "chrome", feature = "firefox")))]
    {
        let _ = bootstrap_js;
        Err(JsError::new("no JS engine feature enabled"))
    }
}

/// Default engine type for the compiled browser family.
#[cfg(feature = "chrome")]
pub type DefaultEngine = v8_engine::V8Engine;

/// Default engine type for the compiled browser family.
#[cfg(all(not(feature = "chrome"), feature = "firefox"))]
pub type DefaultEngine = firefox_stub::FirefoxStubEngine;
