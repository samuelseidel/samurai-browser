//! SpiderMonkey backend stub (`firefox` feature) until M4b.

use std::cell::RefCell;
use std::rc::Rc;

use lb_persona::BrowserFamily;

use crate::{HostHandler, JsEngine, JsError, JsValue, Realm};

/// Placeholder engine for the `firefox` build until Servo's `mozjs` lands in M4b.
#[derive(Default)]
pub struct FirefoxStubEngine {
    heap_limit: usize,
}

impl FirefoxStubEngine {
    pub fn new() -> Self {
        Self {
            heap_limit: 128 * 1024 * 1024,
        }
    }
}

impl JsEngine for FirefoxStubEngine {
    type Realm = FirefoxStubRealm;

    fn family(&self) -> BrowserFamily {
        BrowserFamily::Firefox
    }

    fn new_realm(&mut self) -> FirefoxStubRealm {
        FirefoxStubRealm
    }

    fn set_heap_limit(&mut self, bytes: usize) {
        self.heap_limit = bytes;
    }

    fn low_memory_notification(&mut self) {}
}

pub struct FirefoxStubRealm;

impl Realm for FirefoxStubRealm {
    fn evaluate(&mut self, _source: &str, _url: &str) -> Result<JsValue, JsError> {
        Err(JsError::new(
            "SpiderMonkey JS engine (firefox family) is not implemented yet (M4b)",
        ))
    }

    fn perform_microtask_checkpoint(&mut self) {}

    fn bootstrap_host(
        &mut self,
        _handler: Rc<RefCell<dyn HostHandler>>,
        _bootstrap_fn: &str,
        _config_json: &str,
    ) -> Result<(), JsError> {
        Ok(())
    }

    fn dispatch_event(&mut self, _kind: &str, _payload: &str) -> Result<JsValue, JsError> {
        Ok(JsValue::Undefined)
    }

    fn low_memory_notification(&mut self) {}
}
