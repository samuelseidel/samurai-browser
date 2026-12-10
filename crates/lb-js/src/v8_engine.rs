//! V8 JavaScript engine backend (`chrome` feature).
//!
//! Uses `v8` (rusty_v8) with pointer compression, per-isolate heap limits, and
//! startup snapshots so realm creation stays well under the 5 ms budget.

use std::cell::RefCell;
use std::ffi::c_void;
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex, Once};

use lb_persona::BrowserFamily;

use crate::{HostHandler, JsEngine, JsError, JsValue, Realm};

/// Default per-isolate V8 heap limit (128 MiB).
const DEFAULT_HEAP_LIMIT: usize = 128 * 1024 * 1024;

static V8_INIT: Once = Once::new();

#[derive(Default)]
struct IsolateGateState {
    active_realms: usize,
    creating_snapshot: bool,
}

/// V8's `SnapshotCreator` mutates process-global serializer/isolate-group state
/// and cannot overlap with any live `v8::Isolate` on another thread.
/// `SnapshotGateGuard` waits for `active_realms == 0`; `RealmGateGuard` stays
/// held for the full lifetime of each `V8Realm` (dropped after `isolate`).
static ISOLATE_GATE: (Mutex<IsolateGateState>, Condvar) = (
    Mutex::new(IsolateGateState {
        active_realms: 0,
        creating_snapshot: false,
    }),
    Condvar::new(),
);

struct SnapshotGateGuard;

impl SnapshotGateGuard {
    fn acquire() -> Self {
        let (lock, cvar) = &ISOLATE_GATE;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while st.creating_snapshot || st.active_realms > 0 {
            st = cvar
                .wait(st)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        st.creating_snapshot = true;
        Self
    }
}

impl Drop for SnapshotGateGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &ISOLATE_GATE;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.creating_snapshot = false;
        cvar.notify_all();
    }
}

struct RealmGateGuard;

impl RealmGateGuard {
    fn acquire() -> Self {
        let (lock, cvar) = &ISOLATE_GATE;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while st.creating_snapshot {
            st = cvar
                .wait(st)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        st.active_realms += 1;
        Self
    }
}

impl Drop for RealmGateGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &ISOLATE_GATE;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.active_realms = st.active_realms.saturating_sub(1);
        if st.active_realms == 0 {
            cvar.notify_all();
        }
    }
}

/// Initialize the process-wide V8 platform once (thread-safe).
pub fn ensure_v8_initialized() {
    V8_INIT.call_once(|| {
        let platform = v8::new_default_platform(0, false).make_shared();
        v8::V8::initialize_platform(platform);
        v8::V8::initialize();
    });
}

/// Compile `bootstrap_js` into a V8 startup snapshot blob.
pub fn build_startup_snapshot(bootstrap_js: &str) -> Result<Arc<[u8]>, JsError> {
    ensure_v8_initialized();
    let _snapshot_guard = SnapshotGateGuard::acquire();
    let mut iso = v8::Isolate::snapshot_creator(None, None);
    {
        v8::scope!(let handle_scope, &mut iso);
        let ctx = v8::Context::new(handle_scope, Default::default());
        let scope = &mut v8::ContextScope::new(handle_scope, ctx);
        v8::tc_scope!(let tc, scope);

        let code = v8::String::new(tc, bootstrap_js)
            .ok_or_else(|| JsError::new("failed to allocate snapshot bootstrap string"))?;
        let origin = make_script_origin(tc, "samurai://runtime.js");
        let script =
            v8::Script::compile(tc, code, Some(&origin)).ok_or_else(|| extract_tc_error(tc))?;
        script.run(tc).ok_or_else(|| extract_tc_error(tc))?;
        tc.perform_microtask_checkpoint();

        tc.set_default_context(ctx);
    }
    let blob = iso
        .create_blob(v8::FunctionCodeHandling::Keep)
        .ok_or_else(|| JsError::new("V8 failed to create startup snapshot blob"))?;
    Ok(Arc::from(&blob[..]))
}

/// V8 engine factory holding an optional precompiled startup snapshot and
/// per-isolate heap limit.
pub struct V8Engine {
    snapshot: Option<Arc<[u8]>>,
    heap_limit: usize,
}

impl Default for V8Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl V8Engine {
    pub fn new() -> Self {
        ensure_v8_initialized();
        Self {
            snapshot: None,
            heap_limit: DEFAULT_HEAP_LIMIT,
        }
    }

    pub fn with_snapshot(snapshot: Arc<[u8]>) -> Self {
        ensure_v8_initialized();
        Self {
            snapshot: Some(snapshot),
            heap_limit: DEFAULT_HEAP_LIMIT,
        }
    }
}

impl JsEngine for V8Engine {
    type Realm = V8Realm;

    fn family(&self) -> BrowserFamily {
        BrowserFamily::Chrome
    }

    fn new_realm(&mut self) -> V8Realm {
        ensure_v8_initialized();
        let mut params = v8::CreateParams::default().heap_limits(0, self.heap_limit);
        if let Some(snap) = &self.snapshot {
            let owned: Vec<u8> = snap.to_vec();
            params = params.snapshot_blob(v8::StartupData::from(owned));
        }
        let gate = RealmGateGuard::acquire();
        let mut isolate = v8::Isolate::new(params);
        let context = {
            v8::scope!(let handle_scope, &mut isolate);
            let ctx = v8::Context::new(handle_scope, Default::default());
            v8::Global::new(handle_scope, ctx)
        };
        V8Realm {
            dispatch_fn: None,
            context,
            isolate,
            _host_slot: None,
            _gate: gate,
        }
    }

    fn set_heap_limit(&mut self, bytes: usize) {
        self.heap_limit = bytes.max(8 * 1024 * 1024);
    }

    fn low_memory_notification(&mut self) {}
}

struct HostSlot(Rc<RefCell<dyn HostHandler>>);

/// An isolated V8 isolate + default context pair.
///
/// Field drop order is safety-critical:
/// 1. `dispatch_fn` and `context` drop first while `isolate` is still alive.
/// 2. `isolate` drops second, tearing down all V8 closures and `v8::External`s.
/// 3. `_host_slot` drops third so the raw pointer stored in `v8::External` is
///    valid for the entire lifetime of `isolate`.
/// 4. `_gate` drops last so `SnapshotCreator` only runs when zero isolates exist.
pub struct V8Realm {
    dispatch_fn: Option<v8::Global<v8::Function>>,
    context: v8::Global<v8::Context>,
    isolate: v8::OwnedIsolate,
    _host_slot: Option<Box<HostSlot>>,
    _gate: RealmGateGuard,
}

impl Realm for V8Realm {
    fn evaluate(&mut self, source: &str, url: &str) -> Result<JsValue, JsError> {
        v8::scope!(let handle_scope, &mut self.isolate);
        let ctx = v8::Local::new(handle_scope, &self.context);
        let scope = &mut v8::ContextScope::new(handle_scope, ctx);
        v8::tc_scope!(let tc, scope);

        let code = v8::String::new(tc, source)
            .ok_or_else(|| JsError::new("script source exceeds V8 string limit"))?;
        let origin = make_script_origin(tc, url);
        let script = match v8::Script::compile(tc, code, Some(&origin)) {
            Some(s) => s,
            None => return Err(extract_tc_error(tc)),
        };
        match script.run(tc) {
            Some(val) => Ok(v8_to_js_value(tc, val)),
            None => Err(extract_tc_error(tc)),
        }
    }

    fn perform_microtask_checkpoint(&mut self) {
        v8::scope!(let handle_scope, &mut self.isolate);
        let ctx = v8::Local::new(handle_scope, &self.context);
        let scope = &mut v8::ContextScope::new(handle_scope, ctx);
        scope.perform_microtask_checkpoint();
    }

    fn bootstrap_host(
        &mut self,
        handler: Rc<RefCell<dyn HostHandler>>,
        bootstrap_fn: &str,
        config_json: &str,
    ) -> Result<(), JsError> {
        let slot = Box::new(HostSlot(handler));
        let raw_ptr = &*slot as *const HostSlot as *mut c_void;
        // Store the box before exposing `raw_ptr` to V8 so it stays pinned at
        // this heap address until after `self.isolate` drops.
        self._host_slot = Some(slot);

        v8::scope!(let handle_scope, &mut self.isolate);
        let ctx = v8::Local::new(handle_scope, &self.context);
        let scope = &mut v8::ContextScope::new(handle_scope, ctx);
        v8::tc_scope!(let tc, scope);

        let ext = v8::External::new(tc, raw_ptr);
        let host_fn = v8::Function::builder(host_call_callback)
            .data(ext.into())
            .build(tc)
            .ok_or_else(|| JsError::new("failed to create V8 host bridge function"))?;

        let global = ctx.global(tc);
        let fn_key = v8::String::new(tc, bootstrap_fn)
            .ok_or_else(|| JsError::new("failed to allocate bootstrap key"))?;
        let init_val = global
            .get(tc, fn_key.into())
            .ok_or_else(|| JsError::new(format!("missing bootstrap function {bootstrap_fn}")))?;
        let init_fn = v8::Local::<v8::Function>::try_from(init_val)
            .map_err(|_| JsError::new(format!("global {bootstrap_fn} is not a function")))?;

        // Delete the bootstrap hook from `globalThis` immediately so page
        // scripts never see any internal Samurai symbol.
        let _ = global.delete(tc, fn_key.into());

        let cfg_str = v8::String::new(tc, config_json)
            .ok_or_else(|| JsError::new("failed to allocate config JSON string"))?;
        let args: [v8::Local<v8::Value>; 2] = [host_fn.into(), cfg_str.into()];
        let ret = init_fn
            .call(tc, global.into(), &args)
            .ok_or_else(|| extract_tc_error(tc))?;

        if let Ok(dispatch) = v8::Local::<v8::Function>::try_from(ret) {
            self.dispatch_fn = Some(v8::Global::new(tc, dispatch));
        }
        tc.perform_microtask_checkpoint();
        Ok(())
    }

    fn dispatch_event(&mut self, kind: &str, payload: &str) -> Result<JsValue, JsError> {
        let Some(dispatch_global) = &self.dispatch_fn else {
            return Err(JsError::new("realm has no dispatch callback installed"));
        };
        v8::scope!(let handle_scope, &mut self.isolate);
        let ctx = v8::Local::new(handle_scope, &self.context);
        let scope = &mut v8::ContextScope::new(handle_scope, ctx);
        v8::tc_scope!(let tc, scope);

        let dispatch = v8::Local::new(tc, dispatch_global);
        let global = ctx.global(tc);
        let k = v8::String::new(tc, kind)
            .ok_or_else(|| JsError::new("failed to allocate dispatch kind"))?;
        let p = v8::String::new(tc, payload)
            .ok_or_else(|| JsError::new("failed to allocate dispatch payload"))?;
        let args: [v8::Local<v8::Value>; 2] = [k.into(), p.into()];
        match dispatch.call(tc, global.into(), &args) {
            Some(v) => Ok(v8_to_js_value(tc, v)),
            None => Err(extract_tc_error(tc)),
        }
    }

    fn low_memory_notification(&mut self) {
        self.isolate.low_memory_notification();
    }
}

fn host_call_callback(
    scope: &mut v8::PinScope<'_, '_>,
    args: v8::FunctionCallbackArguments,
    mut retval: v8::ReturnValue,
) {
    let data = args.data();
    let Ok(ext) = v8::Local::<v8::External>::try_from(data) else {
        let msg = v8::String::new(scope, "invalid host bridge data").unwrap();
        let err = v8::Exception::error(scope, msg);
        scope.throw_exception(err);
        return;
    };
    let slot_ptr = ext.value() as *const HostSlot;
    if slot_ptr.is_null() {
        let msg = v8::String::new(scope, "null host bridge pointer").unwrap();
        let err = v8::Exception::error(scope, msg);
        scope.throw_exception(err);
        return;
    }

    let op = args.get(0).to_rust_string_lossy(scope);
    let payload = if args.length() >= 2 && !args.get(1).is_undefined() && !args.get(1).is_null() {
        args.get(1).to_rust_string_lossy(scope)
    } else {
        String::new()
    };

    // SAFETY: `slot_ptr` points to the heap-allocated `Box<HostSlot>` stored on
    // `V8Realm._host_slot`, which is declared after `isolate` and therefore
    // outlives this callback and the entire V8 isolate. Single-threaded isolate
    // guarantees no concurrent access.
    let slot = unsafe { &*slot_ptr };
    let result = match slot.0.try_borrow_mut() {
        Ok(mut handler) => handler.call(&op, &payload),
        Err(_) => Err("re-entrant host call not supported".into()),
    };

    match result {
        Ok(out) => {
            if let Some(s) = v8::String::new(scope, &out) {
                retval.set(s.into());
            } else {
                retval.set_undefined();
            }
        }
        Err(err_msg) => {
            let msg = v8::String::new(scope, &err_msg).unwrap();
            let err = v8::Exception::error(scope, msg);
            scope.throw_exception(err);
        }
    }
}

fn make_script_origin<'s>(scope: &v8::PinScope<'s, '_>, url: &str) -> v8::ScriptOrigin<'s> {
    let name = v8::String::new(scope, url).unwrap();
    v8::ScriptOrigin::new(
        scope,
        name.into(),
        0,
        0,
        false,
        0,
        None,
        false,
        false,
        false,
        None,
    )
}

fn v8_to_js_value(scope: &v8::PinScope<'_, '_>, val: v8::Local<'_, v8::Value>) -> JsValue {
    if val.is_undefined() {
        JsValue::Undefined
    } else if val.is_null() {
        JsValue::Null
    } else if val.is_boolean() {
        JsValue::Bool(val.boolean_value(scope))
    } else if val.is_number() {
        JsValue::Number(val.number_value(scope).unwrap_or(f64::NAN))
    } else if val.is_string() {
        JsValue::String(val.to_rust_string_lossy(scope))
    } else if let Some(json) = v8::json::stringify(scope, val) {
        JsValue::Json(json.to_rust_string_lossy(scope))
    } else {
        JsValue::String(val.to_rust_string_lossy(scope))
    }
}

fn extract_tc_error(tc: &v8::PinnedRef<'_, v8::TryCatch<'_, '_, v8::HandleScope<'_>>>) -> JsError {
    let message = tc
        .exception()
        .map(|e| e.to_rust_string_lossy(tc))
        .unwrap_or_else(|| "uncaught JS exception".into());
    let stack = tc.stack_trace().map(|s| s.to_rust_string_lossy(tc));
    JsError { message, stack }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    struct EchoHost;
    impl HostHandler for EchoHost {
        fn call(&mut self, op: &str, payload: &str) -> Result<String, String> {
            Ok(format!("{op}:{payload}"))
        }
    }

    #[test]
    fn evaluates_es2024_and_promises() {
        let mut engine = V8Engine::new();
        let mut realm = engine.new_realm();
        assert_eq!(
            realm.evaluate("1 + 2 * 20", "test.js").unwrap(),
            JsValue::Number(41.0)
        );
        realm
            .evaluate(
                "globalThis.res = 'pending'; Promise.resolve('done').then(v => { globalThis.res = v; });",
                "promise.js",
            )
            .unwrap();
        realm.perform_microtask_checkpoint();
        assert_eq!(
            realm.evaluate("globalThis.res", "check.js").unwrap(),
            JsValue::String("done".into())
        );
    }

    #[test]
    fn startup_snapshot_and_hidden_host_bridge() {
        let snap = build_startup_snapshot(
            r#"
            globalThis.__boot = function(host, cfg) {
                const parsed = JSON.parse(cfg);
                globalThis.ping = (x) => host("echo", parsed.prefix + x);
                return (kind, payload) => kind + "!" + payload;
            };
            "#,
        )
        .unwrap();

        let mut engine = V8Engine::with_snapshot(snap);
        let t0 = Instant::now();
        let mut realm = engine.new_realm();
        let elapsed = t0.elapsed();
        assert!(elapsed.as_millis() < 200, "realm creation took {elapsed:?}");

        realm
            .bootstrap_host(
                Rc::new(RefCell::new(EchoHost)),
                "__boot",
                r#"{"prefix":"hi-"}"#,
            )
            .unwrap();

        // Internal bootstrap symbol must be deleted from globalThis.
        assert_eq!(
            realm
                .evaluate("typeof globalThis.__boot", "leak.js")
                .unwrap(),
            JsValue::String("undefined".into())
        );
        assert_eq!(
            realm.evaluate("ping('samurai')", "call.js").unwrap(),
            JsValue::String("echo:hi-samurai".into())
        );
        assert_eq!(
            realm.dispatch_event("tick", "42").unwrap(),
            JsValue::String("tick!42".into())
        );
    }
}
