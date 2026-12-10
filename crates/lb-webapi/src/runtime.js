// Samurai Browser Web API & DOM Runtime
//
// Compiled once into the V8 startup snapshot. On realm creation, the Rust host
// invokes `globalThis.__samurai_bootstrap(hostCall, configJson)` and deletes
// `__samurai_bootstrap` immediately so zero internal symbols leak into the
// page's main world.

globalThis.__samurai_bootstrap = function __samurai_bootstrap(hostCall, configJson) {
  "use strict";

  const cfg = JSON.parse(configJson);

  function call(op, payload) {
    const raw = hostCall(op, payload === undefined ? "" : JSON.stringify(payload));
    return raw ? JSON.parse(raw) : null;
  }

  // ---- Wrapper cache: preserves strict DOM object identity (el === el) ----
  const nodeCache = new Map();
  const listenerMap = new WeakMap();
  const pendingFetches = new Map();
  const pendingXhrs = new Map();
  const timerCallbacks = new Map();
  let currentScriptId = null;
  let readyState = "loading";

  // ---- Events ----
  class Event {
    constructor(type, init) {
      this.type = String(type);
      const o = init || {};
      this.bubbles = Boolean(o.bubbles);
      this.cancelable = Boolean(o.cancelable);
      this.composed = Boolean(o.composed);
      this.defaultPrevented = false;
      this.eventPhase = 0;
      this.target = null;
      this.currentTarget = null;
      this.srcElement = null;
      this.isTrusted = false;
      this.timeStamp = performance.now();
      this._stop = false;
      this._stopImmediate = false;
    }
    preventDefault() {
      if (this.cancelable) this.defaultPrevented = true;
    }
    stopPropagation() {
      this._stop = true;
    }
    stopImmediatePropagation() {
      this._stop = true;
      this._stopImmediate = true;
    }
    composedPath() {
      return this.target ? [this.target] : [];
    }
    initEvent(type, bubbles, cancelable) {
      this.type = String(type);
      this.bubbles = Boolean(bubbles);
      this.cancelable = Boolean(cancelable);
    }
  }
  Event.NONE = 0;
  Event.CAPTURING_PHASE = 1;
  Event.AT_TARGET = 2;
  Event.BUBBLING_PHASE = 3;

  class CustomEvent extends Event {
    constructor(type, init) {
      super(type, init);
      this.detail = init && "detail" in init ? init.detail : null;
    }
    initCustomEvent(type, bubbles, cancelable, detail) {
      this.initEvent(type, bubbles, cancelable);
      this.detail = detail;
    }
  }

  class UIEvent extends Event {
    constructor(type, init) {
      super(type, init);
      this.view = (init && init.view) || null;
      this.detail = (init && init.detail) || 0;
    }
  }

  class MouseEvent extends UIEvent {
    constructor(type, init) {
      super(type, init);
      const o = init || {};
      this.clientX = o.clientX || 0;
      this.clientY = o.clientY || 0;
      this.screenX = o.screenX || 0;
      this.screenY = o.screenY || 0;
      this.pageX = o.pageX || this.clientX;
      this.pageY = o.pageY || this.clientY;
      this.button = o.button || 0;
      this.buttons = o.buttons || 0;
      this.ctrlKey = Boolean(o.ctrlKey);
      this.shiftKey = Boolean(o.shiftKey);
      this.altKey = Boolean(o.altKey);
      this.metaKey = Boolean(o.metaKey);
      this.relatedTarget = o.relatedTarget || null;
    }
  }

  class PointerEvent extends MouseEvent {
    constructor(type, init) {
      super(type, init);
      const o = init || {};
      this.pointerId = o.pointerId || 1;
      this.pointerType = o.pointerType || "mouse";
      this.isPrimary = o.isPrimary !== undefined ? Boolean(o.isPrimary) : true;
    }
  }

  class KeyboardEvent extends UIEvent {
    constructor(type, init) {
      super(type, init);
      const o = init || {};
      this.key = o.key || "";
      this.code = o.code || "";
      this.keyCode = o.keyCode || 0;
      this.which = o.which || this.keyCode;
      this.ctrlKey = Boolean(o.ctrlKey);
      this.shiftKey = Boolean(o.shiftKey);
      this.altKey = Boolean(o.altKey);
      this.metaKey = Boolean(o.metaKey);
      this.repeat = Boolean(o.repeat);
    }
  }

  class FocusEvent extends UIEvent {
    constructor(type, init) {
      super(type, init);
      this.relatedTarget = (init && init.relatedTarget) || null;
    }
  }

  class InputEvent extends UIEvent {
    constructor(type, init) {
      super(type, init);
      const o = init || {};
      this.data = o.data !== undefined ? o.data : null;
      this.inputType = o.inputType || "";
    }
  }

  class ErrorEvent extends Event {
    constructor(type, init) {
      super(type, init);
      const o = init || {};
      this.message = o.message || "";
      this.filename = o.filename || "";
      this.lineno = o.lineno || 0;
      this.colno = o.colno || 0;
      this.error = o.error || null;
    }
  }

  class MessageEvent extends Event {
    constructor(type, init) {
      super(type, init);
      const o = init || {};
      this.data = o.data !== undefined ? o.data : null;
      this.origin = o.origin || "";
      this.lastEventId = o.lastEventId || "";
      this.source = o.source || null;
      this.ports = o.ports || [];
    }
  }

  class ProgressEvent extends Event {
    constructor(type, init) {
      super(type, init);
      const o = init || {};
      this.lengthComputable = Boolean(o.lengthComputable);
      this.loaded = o.loaded || 0;
      this.total = o.total || 0;
    }
  }

  class HashChangeEvent extends Event {
    constructor(type, init) {
      super(type, init);
      const o = init || {};
      this.oldURL = o.oldURL || "";
      this.newURL = o.newURL || "";
    }
  }

  class PopStateEvent extends Event {
    constructor(type, init) {
      super(type, init);
      this.state = init && "state" in init ? init.state : null;
    }
  }

  class PromiseRejectionEvent extends Event {
    constructor(type, init) {
      super(type, init);
      const o = init || {};
      this.promise = o.promise || null;
      this.reason = o.reason;
    }
  }

  function getListeners(target) {
    let map = listenerMap.get(target);
    if (!map) {
      map = new Map();
      listenerMap.set(target, map);
    }
    return map;
  }

  function invokeListeners(target, event, phase) {
    const map = listenerMap.get(target);
    event.currentTarget = target;
    event.eventPhase = phase;
    if (map) {
      const list = map.get(event.type);
      if (list && list.length) {
        const snapshot = list.slice();
        for (let i = 0; i < snapshot.length; i++) {
          const entry = snapshot[i];
          if (phase === Event.CAPTURING_PHASE && !entry.capture) continue;
          if (phase === Event.BUBBLING_PHASE && entry.capture) continue;
          if (entry.once) {
            const idx = list.indexOf(entry);
            if (idx !== -1) list.splice(idx, 1);
          }
          if (typeof entry.listener === "function") {
            entry.listener.call(target, event);
          } else if (entry.listener && typeof entry.listener.handleEvent === "function") {
            entry.listener.handleEvent(event);
          }
          if (event._stopImmediate) break;
        }
      }
    }
    if (phase !== Event.CAPTURING_PHASE && !event._stopImmediate) {
      const prop = target["on" + event.type];
      if (typeof prop === "function") {
        const res = prop.call(target, event);
        if (res === false) event.preventDefault();
      }
    }
  }

  class EventTarget {
    addEventListener(type, listener, options) {
      if (!listener) return;
      const t = String(type);
      const capture = typeof options === "boolean" ? options : Boolean(options && options.capture);
      const once = Boolean(options && typeof options === "object" && options.once);
      const signal = options && typeof options === "object" ? options.signal : null;
      if (signal && signal.aborted) return;
      const map = getListeners(this);
      let list = map.get(t);
      if (!list) {
        list = [];
        map.set(t, list);
      }
      for (let i = 0; i < list.length; i++) {
        if (list[i].listener === listener && list[i].capture === capture) return;
      }
      const entry = { listener, capture, once };
      list.push(entry);
      if (signal && typeof signal.addEventListener === "function") {
        signal.addEventListener("abort", () => this.removeEventListener(t, listener, capture), { once: true });
      }
    }
    removeEventListener(type, listener, options) {
      const map = listenerMap.get(this);
      if (!map) return;
      const list = map.get(String(type));
      if (!list) return;
      const capture = typeof options === "boolean" ? options : Boolean(options && options.capture);
      for (let i = 0; i < list.length; i++) {
        if (list[i].listener === listener && list[i].capture === capture) {
          list.splice(i, 1);
          return;
        }
      }
    }
    dispatchEvent(event) {
      event.target = this;
      event.srcElement = this;
      const path = [];
      let cur = this;
      while (cur) {
        path.push(cur);
        if (cur instanceof Node) {
          const p = cur.parentNode;
          if (p) {
            cur = p;
          } else if (cur === document) {
            cur = globalThis;
          } else {
            cur = null;
          }
        } else {
          cur = null;
        }
      }
      // Capture phase (outermost -> parent)
      for (let i = path.length - 1; i >= 1 && !event._stop; i--) {
        invokeListeners(path[i], event, Event.CAPTURING_PHASE);
      }
      // Target phase
      if (!event._stop) {
        invokeListeners(this, event, Event.AT_TARGET);
      }
      // Bubble phase
      if (event.bubbles) {
        for (let i = 1; i < path.length && !event._stop; i++) {
          invokeListeners(path[i], event, Event.BUBBLING_PHASE);
        }
      }
      event.currentTarget = null;
      event.eventPhase = Event.NONE;
      return !event.defaultPrevented;
    }
  }

  // ---- AbortController / AbortSignal ----
  class AbortSignal extends EventTarget {
    constructor() {
      super();
      this.aborted = false;
      this.reason = undefined;
      this.onabort = null;
    }
    throwIfAborted() {
      if (this.aborted) throw this.reason || new DOMException("The operation was aborted.", "AbortError");
    }
    static abort(reason) {
      const s = new AbortSignal();
      s.aborted = true;
      s.reason = reason !== undefined ? reason : new DOMException("The operation was aborted.", "AbortError");
      return s;
    }
    static timeout(ms) {
      const c = new AbortController();
      setTimeout(() => c.abort(new DOMException("The operation timed out.", "TimeoutError")), ms);
      return c.signal;
    }
  }

  class AbortController {
    constructor() {
      this.signal = new AbortSignal();
    }
    abort(reason) {
      if (this.signal.aborted) return;
      this.signal.aborted = true;
      this.signal.reason = reason !== undefined ? reason : new DOMException("The operation was aborted.", "AbortError");
      this.signal.dispatchEvent(new Event("abort"));
    }
  }

  class DOMException extends Error {
    constructor(message, name) {
      super(message || "");
      this.name = name || "Error";
    }
  }

  // ---- DOM Collections ----
  class NodeList extends Array {
    item(i) {
      return i >= 0 && i < this.length ? this[i] : null;
    }
  }

  class HTMLCollection extends Array {
    item(i) {
      return i >= 0 && i < this.length ? this[i] : null;
    }
    namedItem(name) {
      for (let i = 0; i < this.length; i++) {
        if (this[i].id === name || this[i].getAttribute("name") === name) return this[i];
      }
      return null;
    }
  }

  class DOMRect {
    constructor(x = 0, y = 0, width = 0, height = 0) {
      this.x = x;
      this.y = y;
      this.width = width;
      this.height = height;
      this.top = y;
      this.left = x;
      this.right = x + width;
      this.bottom = y + height;
    }
    toJSON() {
      return { x: this.x, y: this.y, width: this.width, height: this.height, top: this.top, right: this.right, bottom: this.bottom, left: this.left };
    }
  }

  // ---- DOMTokenList (classList) ----
  class DOMTokenList {
    constructor(el) {
      this._el = el;
    }
    _tokens() {
      const c = this._el.getAttribute("class") || "";
      return c.trim() ? c.trim().split(/\s+/) : [];
    }
    _save(arr) {
      this._el.setAttribute("class", arr.join(" "));
    }
    get length() { return this._tokens().length; }
    get value() { return this._el.getAttribute("class") || ""; }
    set value(v) { this._el.setAttribute("class", String(v)); }
    item(i) { const t = this._tokens(); return i >= 0 && i < t.length ? t[i] : null; }
    contains(tok) { return this._tokens().includes(String(tok)); }
    add(...tokens) {
      const arr = this._tokens();
      for (const tok of tokens) {
        const s = String(tok);
        if (s && !arr.includes(s)) arr.push(s);
      }
      this._save(arr);
    }
    remove(...tokens) {
      const set = new Set(tokens.map(String));
      this._save(this._tokens().filter((t) => !set.has(t)));
    }
    toggle(tok, force) {
      const s = String(tok);
      const has = this.contains(s);
      if (force === true || (force === undefined && !has)) {
        if (!has) this.add(s);
        return true;
      }
      if (has) this.remove(s);
      return false;
    }
    replace(oldTok, newTok) {
      const arr = this._tokens();
      const i = arr.indexOf(String(oldTok));
      if (i === -1) return false;
      arr[i] = String(newTok);
      this._save(arr);
      return true;
    }
    forEach(cb, thisArg) { this._tokens().forEach((v, i) => cb.call(thisArg, v, i, this)); }
    [Symbol.iterator]() { return this._tokens()[Symbol.iterator](); }
    toString() { return this.value; }
  }

  // ---- CSSStyleDeclaration ----
  function camelToKebab(s) {
    return s.startsWith("--") ? s : s.replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
  }
  function createStyleProxy(el) {
    const parseMap = () => {
      const raw = el ? (el.getAttribute("style") || "") : "";
      const map = new Map();
      for (const part of raw.split(";")) {
        const idx = part.indexOf(":");
        if (idx === -1) continue;
        const k = part.slice(0, idx).trim().toLowerCase();
        const v = part.slice(idx + 1).trim();
        if (k) map.set(k, v);
      }
      return map;
    };
    const saveMap = (map) => {
      if (!el) return;
      const parts = [];
      for (const [k, v] of map) {
        if (v !== "") parts.push(`${k}: ${v}`);
      }
      if (parts.length) el.setAttribute("style", parts.join("; "));
      else el.removeAttribute("style");
    };
    const base = {
      get cssText() { return el ? (el.getAttribute("style") || "") : ""; },
      set cssText(v) { if (el) el.setAttribute("style", String(v)); },
      get length() { return parseMap().size; },
      getPropertyValue(prop) { return parseMap().get(String(prop).toLowerCase()) || ""; },
      setProperty(prop, val) {
        const map = parseMap();
        const k = String(prop).toLowerCase();
        if (val === "" || val === null || val === undefined) map.delete(k);
        else map.set(k, String(val));
        saveMap(map);
      },
      removeProperty(prop) {
        const map = parseMap();
        const k = String(prop).toLowerCase();
        const prev = map.get(k) || "";
        map.delete(k);
        saveMap(map);
        return prev;
      },
      item(i) { return Array.from(parseMap().keys())[i] || ""; },
    };
    return new Proxy(base, {
      get(target, prop) {
        if (typeof prop === "symbol" || prop in target) return target[prop];
        return target.getPropertyValue(camelToKebab(String(prop)));
      },
      set(target, prop, value) {
        if (prop === "cssText") { target.cssText = value; return true; }
        target.setProperty(camelToKebab(String(prop)), value);
        return true;
      },
    });
  }

  function createDatasetProxy(el) {
    return new Proxy({}, {
      get(_t, prop) {
        if (typeof prop === "symbol") return undefined;
        const attr = "data-" + camelToKebab(String(prop));
        const val = el.getAttribute(attr);
        return val === null ? undefined : val;
      },
      set(_t, prop, value) {
        const attr = "data-" + camelToKebab(String(prop));
        el.setAttribute(attr, String(value));
        return true;
      },
      deleteProperty(_t, prop) {
        const attr = "data-" + camelToKebab(String(prop));
        el.removeAttribute(attr);
        return true;
      },
      has(_t, prop) {
        if (typeof prop === "symbol") return false;
        return el.hasAttribute("data-" + camelToKebab(String(prop)));
      },
      ownKeys() {
        return el.getAttributeNames()
          .filter((n) => n.startsWith("data-"))
          .map((n) => n.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase()));
      },
      getOwnPropertyDescriptor(_t, prop) {
        const attr = "data-" + camelToKebab(String(prop));
        if (!el.hasAttribute(attr)) return undefined;
        return { configurable: true, enumerable: true, value: el.getAttribute(attr), writable: true };
      },
    });
  }

  // ---- Node wrapping ----
  function wrapNode(info) {
    if (info === null || info === undefined) return null;
    const id = typeof info === "number" ? info : info.id;
    const cached = nodeCache.get(id);
    if (cached) return cached;
    const meta = typeof info === "number" ? call("dom.info", { id }) : info;
    if (!meta) return null;
    let node;
    switch (meta.type) {
      case 9:
        node = new HTMLDocument(id);
        break;
      case 1:
        node = createElementWrapper(id, meta.tag, meta.ns);
        break;
      case 3:
        node = new Text(id);
        break;
      case 8:
        node = new Comment(id);
        break;
      case 10:
        node = new DocumentType(id, meta.name || "html", meta.publicId || "", meta.systemId || "");
        break;
      case 11:
        node = new DocumentFragment(id);
        break;
      default:
        node = new Node(id, meta.type);
    }
    nodeCache.set(id, node);
    return node;
  }

  function wrapNodeList(ids) {
    const out = new NodeList();
    if (!ids) return out;
    for (let i = 0; i < ids.length; i++) {
      const n = wrapNode(ids[i]);
      if (n) out.push(n);
    }
    return out;
  }

  function wrapHtmlCollection(ids) {
    const out = new HTMLCollection();
    if (!ids) return out;
    for (let i = 0; i < ids.length; i++) {
      const n = wrapNode(ids[i]);
      if (n) out.push(n);
    }
    return out;
  }

  // ---- DOM Node classes ----
  class Node extends EventTarget {
    constructor(id, nodeType) {
      super();
      this._id = id;
      this._nodeType = nodeType;
    }
    get nodeType() { return this._nodeType; }
    get nodeName() {
      if (this._nodeType === 9) return "#document";
      if (this._nodeType === 3) return "#text";
      if (this._nodeType === 8) return "#comment";
      if (this._nodeType === 11) return "#document-fragment";
      return this.tagName || "";
    }
    get ownerDocument() { return this._nodeType === 9 ? null : document; }
    get parentNode() { return wrapNode(call("dom.parent", { id: this._id })); }
    get parentElement() {
      const p = this.parentNode;
      return p && p.nodeType === 1 ? p : null;
    }
    get childNodes() { return wrapNodeList(call("dom.children", { id: this._id })); }
    get firstChild() { return wrapNode(call("dom.firstChild", { id: this._id })); }
    get lastChild() { return wrapNode(call("dom.lastChild", { id: this._id })); }
    get nextSibling() { return wrapNode(call("dom.nextSibling", { id: this._id })); }
    get previousSibling() { return wrapNode(call("dom.prevSibling", { id: this._id })); }
    get isConnected() { return Boolean(call("dom.isConnected", { id: this._id })); }
    get textContent() { return call("dom.getText", { id: this._id }); }
    set textContent(v) { call("dom.setText", { id: this._id, text: v === null || v === undefined ? "" : String(v) }); }
    get nodeValue() {
      if (this._nodeType === 3 || this._nodeType === 8) return this.textContent;
      return null;
    }
    set nodeValue(v) {
      if (this._nodeType === 3 || this._nodeType === 8) this.textContent = v;
    }
    hasChildNodes() { return this.firstChild !== null; }
    appendChild(child) {
      if (!child || typeof child._id !== "number") throw new TypeError("parameter 1 is not of type 'Node'");
      call("dom.appendChild", { parent: this._id, child: child._id });
      return child;
    }
    insertBefore(newChild, refChild) {
      if (!newChild || typeof newChild._id !== "number") throw new TypeError("parameter 1 is not of type 'Node'");
      call("dom.insertBefore", {
        parent: this._id,
        child: newChild._id,
        refChild: refChild && typeof refChild._id === "number" ? refChild._id : null,
      });
      return newChild;
    }
    removeChild(child) {
      if (!child || typeof child._id !== "number") throw new TypeError("parameter 1 is not of type 'Node'");
      call("dom.removeChild", { parent: this._id, child: child._id });
      return child;
    }
    replaceChild(newChild, oldChild) {
      if (!newChild || !oldChild) throw new TypeError("arguments must be Nodes");
      call("dom.replaceChild", { parent: this._id, newChild: newChild._id, oldChild: oldChild._id });
      return oldChild;
    }
    cloneNode(deep) {
      const id = call("dom.cloneNode", { id: this._id, deep: Boolean(deep) });
      return wrapNode(id);
    }
    contains(other) {
      if (!other || typeof other._id !== "number") return false;
      return Boolean(call("dom.contains", { ancestor: this._id, target: other._id }));
    }
    getRootNode() {
      let cur = this;
      while (cur.parentNode) cur = cur.parentNode;
      return cur;
    }
    normalize() {}
    compareDocumentPosition(other) {
      if (this === other) return 0;
      if (this.contains(other)) return 20;
      if (other && other.contains && other.contains(this)) return 10;
      return 4;
    }
  }
  Node.ELEMENT_NODE = 1;
  Node.TEXT_NODE = 3;
  Node.COMMENT_NODE = 8;
  Node.DOCUMENT_NODE = 9;
  Node.DOCUMENT_TYPE_NODE = 10;
  Node.DOCUMENT_FRAGMENT_NODE = 11;

  class CharacterData extends Node {
    get data() { return this.textContent; }
    set data(v) { this.textContent = v; }
    get length() { return this.data.length; }
    substringData(offset, count) { return this.data.slice(offset, offset + count); }
    appendData(s) { this.data = this.data + String(s); }
    remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  }

  class Text extends CharacterData {
    constructor(id) {
      if (typeof id !== "number") {
        const text = id === undefined ? "" : String(id);
        id = call("dom.createText", { text });
      }
      super(id, 3);
      nodeCache.set(id, this);
    }
    get wholeText() { return this.data; }
    splitText(offset) {
      const rest = this.data.slice(offset);
      this.data = this.data.slice(0, offset);
      const next = document.createTextNode(rest);
      if (this.parentNode) this.parentNode.insertBefore(next, this.nextSibling);
      return next;
    }
  }

  class Comment extends CharacterData {
    constructor(id) {
      if (typeof id !== "number") {
        const text = id === undefined ? "" : String(id);
        id = call("dom.createComment", { text });
      }
      super(id, 8);
      nodeCache.set(id, this);
    }
  }

  class DocumentType extends Node {
    constructor(id, name, publicId, systemId) {
      super(id, 10);
      this.name = name;
      this.publicId = publicId;
      this.systemId = systemId;
    }
    get nodeName() { return this.name; }
  }

  function toNode(x) {
    return x instanceof Node ? x : document.createTextNode(String(x));
  }

  class DocumentFragment extends Node {
    constructor(id) {
      if (typeof id !== "number") {
        id = call("dom.createFragment", {});
      }
      super(id, 11);
      nodeCache.set(id, this);
    }
    get children() { return wrapHtmlCollection(call("dom.elementChildren", { id: this._id })); }
    get childElementCount() { return this.children.length; }
    get firstElementChild() { return wrapNode(call("dom.firstElementChild", { id: this._id })); }
    get lastElementChild() { return wrapNode(call("dom.lastElementChild", { id: this._id })); }
    querySelector(sel) { return wrapNode(call("dom.querySelector", { id: this._id, selector: String(sel) })); }
    querySelectorAll(sel) { return wrapNodeList(call("dom.querySelectorAll", { id: this._id, selector: String(sel) })); }
    getElementById(id) { return this.querySelector("#" + String(id)); }
    append(...nodes) { for (const n of nodes) this.appendChild(toNode(n)); }
    prepend(...nodes) {
      const first = this.firstChild;
      for (const n of nodes) this.insertBefore(toNode(n), first);
    }
  }

  class Element extends Node {
    constructor(id, tag, ns) {
      super(id, 1);
      this._tag = tag;
      this._ns = ns || "http://www.w3.org/1999/xhtml";
      this._classList = null;
      this._style = null;
      this._dataset = null;
    }
    get localName() { return this._tag; }
    get namespaceURI() { return this._ns; }
    get tagName() {
      return this._ns === "http://www.w3.org/1999/xhtml" ? this._tag.toUpperCase() : this._tag;
    }
    get nodeName() { return this.tagName; }
    get id() { return this.getAttribute("id") || ""; }
    set id(v) { this.setAttribute("id", String(v)); }
    get className() { return this.getAttribute("class") || ""; }
    set className(v) { this.setAttribute("class", String(v)); }
    get classList() {
      if (!this._classList) this._classList = new DOMTokenList(this);
      return this._classList;
    }
    get style() {
      if (!this._style) this._style = createStyleProxy(this);
      return this._style;
    }
    set style(v) { this.setAttribute("style", String(v)); }
    get dataset() {
      if (!this._dataset) this._dataset = createDatasetProxy(this);
      return this._dataset;
    }
    get attributes() {
      const attrs = call("dom.getAttrs", { id: this._id }) || [];
      return attrs.map(([name, value]) => ({ name, value, specified: true }));
    }
    getAttribute(name) { return call("dom.getAttr", { id: this._id, name: String(name) }); }
    setAttribute(name, value) { call("dom.setAttr", { id: this._id, name: String(name), value: String(value) }); }
    removeAttribute(name) { call("dom.removeAttr", { id: this._id, name: String(name) }); }
    hasAttribute(name) { return Boolean(call("dom.hasAttr", { id: this._id, name: String(name) })); }
    getAttributeNS(_ns, name) { return this.getAttribute(name); }
    setAttributeNS(_ns, name, value) { this.setAttribute(name, value); }
    removeAttributeNS(_ns, name) { this.removeAttribute(name); }
    hasAttributeNS(_ns, name) { return this.hasAttribute(name); }
    getAttributeNames() { return (call("dom.getAttrs", { id: this._id }) || []).map((a) => a[0]); }
    toggleAttribute(name, force) {
      const has = this.hasAttribute(name);
      if (force === true || (force === undefined && !has)) {
        if (!has) this.setAttribute(name, "");
        return true;
      }
      if (has) this.removeAttribute(name);
      return false;
    }
    get children() { return wrapHtmlCollection(call("dom.elementChildren", { id: this._id })); }
    get childElementCount() { return this.children.length; }
    get firstElementChild() { return wrapNode(call("dom.firstElementChild", { id: this._id })); }
    get lastElementChild() { return wrapNode(call("dom.lastElementChild", { id: this._id })); }
    get nextElementSibling() { return wrapNode(call("dom.nextElementSibling", { id: this._id })); }
    get previousElementSibling() { return wrapNode(call("dom.prevElementSibling", { id: this._id })); }
    get innerHTML() { return call("dom.getInnerHtml", { id: this._id }); }
    set innerHTML(html) { call("dom.setInnerHtml", { id: this._id, html: html === null || html === undefined ? "" : String(html) }); }
    get outerHTML() { return call("dom.getOuterHtml", { id: this._id }); }
    set outerHTML(html) {
      const parent = this.parentNode;
      if (!parent) return;
      const tmp = document.createElement(parent.localName || "div");
      tmp.innerHTML = String(html);
      while (tmp.firstChild) parent.insertBefore(tmp.firstChild, this);
      parent.removeChild(this);
    }
    get innerText() { return call("dom.getInnerText", { id: this._id }); }
    set innerText(v) { this.textContent = v; }
    querySelector(sel) { return wrapNode(call("dom.querySelector", { id: this._id, selector: String(sel) })); }
    querySelectorAll(sel) { return wrapNodeList(call("dom.querySelectorAll", { id: this._id, selector: String(sel) })); }
    matches(sel) { return Boolean(call("dom.matches", { id: this._id, selector: String(sel) })); }
    webkitMatchesSelector(sel) { return this.matches(sel); }
    closest(sel) { return wrapNode(call("dom.closest", { id: this._id, selector: String(sel) })); }
    getElementsByTagName(tag) { return wrapHtmlCollection(call("dom.getByTag", { id: this._id, tag: String(tag) })); }
    getElementsByClassName(cls) { return wrapHtmlCollection(call("dom.getByClass", { id: this._id, names: String(cls) })); }
    append(...nodes) { for (const n of nodes) this.appendChild(toNode(n)); }
    prepend(...nodes) {
      const first = this.firstChild;
      for (const n of nodes) this.insertBefore(toNode(n), first);
    }
    before(...nodes) {
      if (!this.parentNode) return;
      for (const n of nodes) this.parentNode.insertBefore(toNode(n), this);
    }
    after(...nodes) {
      if (!this.parentNode) return;
      const next = this.nextSibling;
      for (const n of nodes) this.parentNode.insertBefore(toNode(n), next);
    }
    replaceWith(...nodes) {
      if (!this.parentNode) return;
      this.before(...nodes);
      this.remove();
    }
    remove() { if (this.parentNode) this.parentNode.removeChild(this); }
    insertAdjacentHTML(pos, html) {
      const p = String(pos).toLowerCase();
      const tmp = document.createElement("div");
      tmp.innerHTML = String(html);
      const frag = document.createDocumentFragment();
      while (tmp.firstChild) frag.appendChild(tmp.firstChild);
      if (p === "beforebegin" && this.parentNode) this.parentNode.insertBefore(frag, this);
      else if (p === "afterbegin") this.insertBefore(frag, this.firstChild);
      else if (p === "beforeend") this.appendChild(frag);
      else if (p === "afterend" && this.parentNode) this.parentNode.insertBefore(frag, this.nextSibling);
    }
    insertAdjacentElement(pos, el) {
      const p = String(pos).toLowerCase();
      if (p === "beforebegin" && this.parentNode) this.parentNode.insertBefore(el, this);
      else if (p === "afterbegin") this.insertBefore(el, this.firstChild);
      else if (p === "beforeend") this.appendChild(el);
      else if (p === "afterend" && this.parentNode) this.parentNode.insertBefore(el, this.nextSibling);
      return el;
    }
    insertAdjacentText(pos, text) {
      this.insertAdjacentElement(pos, document.createTextNode(String(text)));
    }
    getBoundingClientRect() { return new DOMRect(0, 0, 0, 0); }
    getClientRects() { return []; }
    scrollIntoView() {}
    attachShadow() { return new DocumentFragment(); }
    get clientWidth() { return 0; }
    get clientHeight() { return 0; }
    get offsetWidth() { return 0; }
    get offsetHeight() { return 0; }
    get offsetTop() { return 0; }
    get offsetLeft() { return 0; }
    get scrollWidth() { return 0; }
    get scrollHeight() { return 0; }
    get scrollTop() { return 0; }
    set scrollTop(_v) {}
    get scrollLeft() { return 0; }
    set scrollLeft(_v) {}
  }

  class HTMLElement extends Element {
    get hidden() { return this.hasAttribute("hidden"); }
    set hidden(v) { if (v) this.setAttribute("hidden", ""); else this.removeAttribute("hidden"); }
    get title() { return this.getAttribute("title") || ""; }
    set title(v) { this.setAttribute("title", String(v)); }
    get tabIndex() { return Number(this.getAttribute("tabindex") || -1); }
    set tabIndex(v) { this.setAttribute("tabindex", String(v)); }
    get dir() { return this.getAttribute("dir") || ""; }
    set dir(v) { this.setAttribute("dir", String(v)); }
    get lang() { return this.getAttribute("lang") || ""; }
    set lang(v) { this.setAttribute("lang", String(v)); }
    focus() {}
    blur() {}
    click() {
      this.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    }
  }

  class SVGElement extends Element {}
  class HTMLDivElement extends HTMLElement {}
  class HTMLSpanElement extends HTMLElement {}
  class HTMLParagraphElement extends HTMLElement {}
  class HTMLHeadingElement extends HTMLElement {}
  class HTMLUListElement extends HTMLElement {}
  class HTMLOListElement extends HTMLElement {}
  class HTMLLIElement extends HTMLElement {}
  class HTMLTableElement extends HTMLElement {}
  class HTMLStyleElement extends HTMLElement {
    get sheet() { return { cssRules: [], insertRule() { return 0; }, deleteRule() {} }; }
  }
  class HTMLLinkElement extends HTMLElement {
    get href() { return this.getAttribute("href") || ""; }
    set href(v) { this.setAttribute("href", String(v)); }
    get rel() { return this.getAttribute("rel") || ""; }
    set rel(v) { this.setAttribute("rel", String(v)); }
  }
  class HTMLMetaElement extends HTMLElement {
    get name() { return this.getAttribute("name") || ""; }
    set name(v) { this.setAttribute("name", String(v)); }
    get content() { return this.getAttribute("content") || ""; }
    set content(v) { this.setAttribute("content", String(v)); }
  }
  class HTMLAnchorElement extends HTMLElement {
    get href() {
      const raw = this.getAttribute("href");
      if (!raw) return "";
      try { return new URL(raw, location.href).href; } catch { return raw; }
    }
    set href(v) { this.setAttribute("href", String(v)); }
    get pathname() { try { return new URL(this.href).pathname; } catch { return ""; } }
    get search() { try { return new URL(this.href).search; } catch { return ""; } }
    get hash() { try { return new URL(this.href).hash; } catch { return ""; } }
    get host() { try { return new URL(this.href).host; } catch { return ""; } }
    get hostname() { try { return new URL(this.href).hostname; } catch { return ""; } }
    get origin() { try { return new URL(this.href).origin; } catch { return ""; } }
    get protocol() { try { return new URL(this.href).protocol; } catch { return ""; } }
    get rel() { return this.getAttribute("rel") || ""; }
    set rel(v) { this.setAttribute("rel", String(v)); }
    get target() { return this.getAttribute("target") || ""; }
    set target(v) { this.setAttribute("target", String(v)); }
  }
  class HTMLImageElement extends HTMLElement {
    get src() { return this.getAttribute("src") || ""; }
    set src(v) { this.setAttribute("src", String(v)); }
    get alt() { return this.getAttribute("alt") || ""; }
    set alt(v) { this.setAttribute("alt", String(v)); }
    get complete() { return true; }
    get naturalWidth() { return 0; }
    get naturalHeight() { return 0; }
  }
  class HTMLScriptElement extends HTMLElement {
    get src() { return this.getAttribute("src") || ""; }
    set src(v) { this.setAttribute("src", String(v)); }
    get type() { return this.getAttribute("type") || ""; }
    set type(v) { this.setAttribute("type", String(v)); }
    get text() { return this.textContent; }
    set text(v) { this.textContent = v; }
    get async() { return this.hasAttribute("async"); }
    set async(v) { if (v) this.setAttribute("async", ""); else this.removeAttribute("async"); }
    get defer() { return this.hasAttribute("defer"); }
    set defer(v) { if (v) this.setAttribute("defer", ""); else this.removeAttribute("defer"); }
    get noModule() { return this.hasAttribute("nomodule"); }
    set noModule(v) { if (v) this.setAttribute("nomodule", ""); else this.removeAttribute("nomodule"); }
    get crossOrigin() { return this.getAttribute("crossorigin"); }
    set crossOrigin(v) { if (v === null) this.removeAttribute("crossorigin"); else this.setAttribute("crossorigin", String(v)); }
  }
  class HTMLInputElement extends HTMLElement {
    get type() { return this.getAttribute("type") || "text"; }
    set type(v) { this.setAttribute("type", String(v)); }
    get name() { return this.getAttribute("name") || ""; }
    set name(v) { this.setAttribute("name", String(v)); }
    get value() { return this._val !== undefined ? this._val : (this.getAttribute("value") || ""); }
    set value(v) { this._val = String(v); }
    get checked() { return this._checked !== undefined ? this._checked : this.hasAttribute("checked"); }
    set checked(v) { this._checked = Boolean(v); }
    get disabled() { return this.hasAttribute("disabled"); }
    set disabled(v) { if (v) this.setAttribute("disabled", ""); else this.removeAttribute("disabled"); }
    get placeholder() { return this.getAttribute("placeholder") || ""; }
    set placeholder(v) { this.setAttribute("placeholder", String(v)); }
  }
  class HTMLTextAreaElement extends HTMLInputElement {}
  class HTMLButtonElement extends HTMLInputElement {}
  class HTMLSelectElement extends HTMLInputElement {
    get options() { return this.getElementsByTagName("option"); }
  }
  class HTMLOptionElement extends HTMLElement {
    get value() { return this.getAttribute("value") ?? this.textContent; }
    set value(v) { this.setAttribute("value", String(v)); }
    get selected() { return this.hasAttribute("selected"); }
    set selected(v) { if (v) this.setAttribute("selected", ""); else this.removeAttribute("selected"); }
  }
  class HTMLFormElement extends HTMLElement {
    get action() { return this.getAttribute("action") || ""; }
    set action(v) { this.setAttribute("action", String(v)); }
    get method() { return this.getAttribute("method") || "get"; }
    set method(v) { this.setAttribute("method", String(v)); }
    get elements() { return this.querySelectorAll("input,select,textarea,button"); }
    submit() {}
    reset() {}
  }
  class HTMLIFrameElement extends HTMLElement {
    get src() { return this.getAttribute("src") || ""; }
    set src(v) { this.setAttribute("src", String(v)); }
    get contentWindow() { return globalThis; }
    get contentDocument() { return document; }
  }
  class HTMLCanvasElement extends HTMLElement {
    get width() { return Number(this.getAttribute("width") || 300); }
    set width(v) { this.setAttribute("width", String(v)); }
    get height() { return Number(this.getAttribute("height") || 150); }
    set height(v) { this.setAttribute("height", String(v)); }
    getContext() { return null; }
    toDataURL() { return "data:image/png;base64,"; }
  }
  class HTMLTemplateElement extends HTMLElement {
    get content() {
      const f = document.createDocumentFragment();
      f.innerHTML = this.innerHTML;
      return f;
    }
  }

  function createElementWrapper(id, tag, ns) {
    if (ns === "http://www.w3.org/2000/svg") return new SVGElement(id, tag, ns);
    switch (tag) {
      case "div": return new HTMLDivElement(id, tag, ns);
      case "span": return new HTMLSpanElement(id, tag, ns);
      case "p": return new HTMLParagraphElement(id, tag, ns);
      case "h1": case "h2": case "h3": case "h4": case "h5": case "h6": return new HTMLHeadingElement(id, tag, ns);
      case "ul": return new HTMLUListElement(id, tag, ns);
      case "ol": return new HTMLOListElement(id, tag, ns);
      case "li": return new HTMLLIElement(id, tag, ns);
      case "table": return new HTMLTableElement(id, tag, ns);
      case "style": return new HTMLStyleElement(id, tag, ns);
      case "link": return new HTMLLinkElement(id, tag, ns);
      case "meta": return new HTMLMetaElement(id, tag, ns);
      case "a": return new HTMLAnchorElement(id, tag, ns);
      case "img": return new HTMLImageElement(id, tag, ns);
      case "script": return new HTMLScriptElement(id, tag, ns);
      case "input": return new HTMLInputElement(id, tag, ns);
      case "textarea": return new HTMLTextAreaElement(id, tag, ns);
      case "button": return new HTMLButtonElement(id, tag, ns);
      case "select": return new HTMLSelectElement(id, tag, ns);
      case "option": return new HTMLOptionElement(id, tag, ns);
      case "form": return new HTMLFormElement(id, tag, ns);
      case "iframe": return new HTMLIFrameElement(id, tag, ns);
      case "canvas": return new HTMLCanvasElement(id, tag, ns);
      case "template": return new HTMLTemplateElement(id, tag, ns);
      default: return new HTMLElement(id, tag, ns);
    }
  }

  class Document extends Node {
    constructor(id) {
      super(id, 9);
    }
    get documentElement() { return wrapNode(call("dom.documentElement", {})); }
    get head() { return wrapNode(call("dom.head", {})); }
    get body() { return wrapNode(call("dom.body", {})); }
    get title() { return call("dom.getTitle", {}); }
    set title(v) { call("dom.setTitle", { title: String(v) }); }
    get URL() { return location.href; }
    get documentURI() { return location.href; }
    get location() { return location; }
    set location(v) { location.href = v; }
    get domain() { return location.hostname; }
    get referrer() { return cfg.referrer || ""; }
    get readyState() { return readyState; }
    get compatMode() { return "CSS1Compat"; }
    get characterSet() { return "UTF-8"; }
    get charset() { return "UTF-8"; }
    get inputEncoding() { return "UTF-8"; }
    get contentType() { return "text/html"; }
    get defaultView() { return globalThis; }
    get activeElement() { return this.body || this.documentElement; }
    get visibilityState() { return "visible"; }
    get hidden() { return false; }
    get currentScript() { return currentScriptId !== null ? wrapNode(currentScriptId) : null; }
    get cookie() { return call("cookie.get", {}) || ""; }
    set cookie(v) { call("cookie.set", { value: String(v) }); }
    get scripts() { return this.getElementsByTagName("script"); }
    get images() { return this.getElementsByTagName("img"); }
    get forms() { return this.getElementsByTagName("form"); }
    get links() { return this.querySelectorAll("a[href], area[href]"); }
    get styleSheets() { return []; }
    get implementation() {
      return {
        createHTMLDocument(title) { return document; },
        hasFeature() { return true; },
      };
    }
    hasFocus() { return true; }
    createElement(tag) {
      const id = call("dom.createElement", { tag: String(tag) });
      return wrapNode(id);
    }
    createElementNS(ns, tag) {
      const id = call("dom.createElementNS", { ns: ns ? String(ns) : "", tag: String(tag) });
      return wrapNode(id);
    }
    createTextNode(text) {
      const id = call("dom.createText", { text: String(text) });
      return wrapNode(id);
    }
    createComment(text) {
      const id = call("dom.createComment", { text: String(text) });
      return wrapNode(id);
    }
    createDocumentFragment() {
      const id = call("dom.createFragment", {});
      return wrapNode(id);
    }
    createEvent(iface) {
      if (iface === "CustomEvent") return new CustomEvent("");
      if (iface === "MouseEvents" || iface === "MouseEvent") return new MouseEvent("");
      return new Event("");
    }
    importNode(node, deep) { return node.cloneNode(deep); }
    adoptNode(node) { if (node.parentNode) node.parentNode.removeChild(node); return node; }
    getElementById(id) { return wrapNode(call("dom.getById", { id: String(id) })); }
    getElementsByTagName(tag) { return wrapHtmlCollection(call("dom.getByTag", { id: 0, tag: String(tag) })); }
    getElementsByClassName(cls) { return wrapHtmlCollection(call("dom.getByClass", { id: 0, names: String(cls) })); }
    getElementsByName(name) { return this.querySelectorAll(`[name="${String(name).replace(/"/g, '\\"')}"]`); }
    querySelector(sel) { return wrapNode(call("dom.querySelector", { id: 0, selector: String(sel) })); }
    querySelectorAll(sel) { return wrapNodeList(call("dom.querySelectorAll", { id: 0, selector: String(sel) })); }
    write(...args) { call("dom.docWrite", { html: args.map(String).join("") }); }
    writeln(...args) { this.write(...args, "\n"); }
    open() {}
    close() {}
    execCommand() { return false; }
    elementFromPoint() { return this.body; }
    elementsFromPoint() { return this.body ? [this.body] : []; }
    createRange() {
      return {
        selectNodeContents() {},
        setStart() {},
        setEnd() {},
        collapse() {},
        createContextualFragment(html) {
          const tmp = document.createElement("div");
          tmp.innerHTML = String(html);
          const frag = document.createDocumentFragment();
          while (tmp.firstChild) frag.appendChild(tmp.firstChild);
          return frag;
        },
        getBoundingClientRect() { return new DOMRect(); },
      };
    }
    createTreeWalker(root) {
      let cur = root;
      return {
        get currentNode() { return cur; },
        set currentNode(n) { cur = n; },
        nextNode() { return null; },
      };
    }
  }
  class HTMLDocument extends Document {}

  // ---- URL & URLSearchParams ----
  class URLSearchParams {
    constructor(init) {
      this._entries = [];
      if (!init) return;
      if (typeof init === "string") {
        const s = init.startsWith("?") ? init.slice(1) : init;
        if (s) {
          for (const pair of s.split("&")) {
            const idx = pair.indexOf("=");
            const k = decodeURIComponent((idx === -1 ? pair : pair.slice(0, idx)).replace(/\+/g, " "));
            const v = idx === -1 ? "" : decodeURIComponent(pair.slice(idx + 1).replace(/\+/g, " "));
            this._entries.push([k, v]);
          }
        }
      } else if (init instanceof URLSearchParams) {
        this._entries = init._entries.map(([k, v]) => [k, v]);
      } else if (Array.isArray(init)) {
        for (const [k, v] of init) this._entries.push([String(k), String(v)]);
      } else if (typeof init === "object") {
        for (const k of Object.keys(init)) this._entries.push([k, String(init[k])]);
      }
    }
    append(k, v) { this._entries.push([String(k), String(v)]); }
    delete(k) { const s = String(k); this._entries = this._entries.filter(([ek]) => ek !== s); }
    get(k) { const s = String(k); const f = this._entries.find(([ek]) => ek === s); return f ? f[1] : null; }
    getAll(k) { const s = String(k); return this._entries.filter(([ek]) => ek === s).map(([, v]) => v); }
    has(k) { const s = String(k); return this._entries.some(([ek]) => ek === s); }
    set(k, v) {
      const s = String(k), val = String(v);
      let set = false;
      this._entries = this._entries.filter(([ek]) => {
        if (ek !== s) return true;
        if (!set) { set = true; return true; }
        return false;
      });
      if (set) {
        const item = this._entries.find(([ek]) => ek === s);
        if (item) item[1] = val;
      } else {
        this._entries.push([s, val]);
      }
    }
    sort() { this._entries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)); }
    entries() { return this._entries[Symbol.iterator](); }
    keys() { return this._entries.map(([k]) => k)[Symbol.iterator](); }
    values() { return this._entries.map(([, v]) => v)[Symbol.iterator](); }
    forEach(cb, thisArg) { this._entries.forEach(([k, v]) => cb.call(thisArg, v, k, this)); }
    [Symbol.iterator]() { return this.entries(); }
    get size() { return this._entries.length; }
    toString() {
      return this._entries.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");
    }
  }

  class URL {
    constructor(input, base) {
      const parsed = call("url.parse", { input: String(input), base: base !== undefined ? String(base) : null });
      if (!parsed || parsed.error) throw new TypeError(`Invalid URL: ${input}`);
      this._href = parsed.href;
      this.protocol = parsed.protocol;
      this.username = parsed.username;
      this.password = parsed.password;
      this.host = parsed.host;
      this.hostname = parsed.hostname;
      this.port = parsed.port;
      this.pathname = parsed.pathname;
      this.search = parsed.search;
      this.hash = parsed.hash;
      this.origin = parsed.origin;
      this.searchParams = new URLSearchParams(this.search);
    }
    get href() {
      const sp = this.searchParams.toString();
      const q = sp ? "?" + sp : "";
      if (q !== this.search) {
        this.search = q;
        return `${this.protocol}//${this.host}${this.pathname}${this.search}${this.hash}`;
      }
      return this._href;
    }
    set href(v) {
      const u = new URL(v);
      Object.assign(this, u);
    }
    toString() { return this.href; }
    toJSON() { return this.href; }
    static canParse(input, base) {
      try { new URL(input, base); return true; } catch { return false; }
    }
    static createObjectURL() { return "blob:samurai/" + crypto.randomUUID(); }
    static revokeObjectURL() {}
  }

  // ---- Standard prototype constructors (frameworks monkey-patch History.prototype, Storage.prototype, etc.) ----
  class Window extends EventTarget {}
  class History {}
  class Location {}
  class Navigator {}
  class Screen {}
  class Storage {}
  class Performance {}
  class Crypto {}

  // ---- Location & History ----
  let currentUrl = new URL(cfg.url);
  const location = Object.assign(Object.create(Location.prototype), {
    get href() { return currentUrl.href; },
    set href(v) { currentUrl = new URL(v, currentUrl.href); call("nav.setUrl", { url: currentUrl.href }); },
    get origin() { return currentUrl.origin; },
    get protocol() { return currentUrl.protocol; },
    get host() { return currentUrl.host; },
    get hostname() { return currentUrl.hostname; },
    get port() { return currentUrl.port; },
    get pathname() { return currentUrl.pathname; },
    get search() { return currentUrl.search; },
    get hash() { return currentUrl.hash; },
    set hash(v) { currentUrl.hash = v.startsWith("#") ? v : "#" + v; },
    assign(v) { this.href = v; },
    replace(v) { this.href = v; },
    reload() {},
    toString() { return currentUrl.href; },
  });

  let historyState = null;
  let historyLen = 1;
  Object.assign(History.prototype, {
    pushState(state, _unused, url) {
      historyState = state;
      historyLen++;
      if (url !== undefined && url !== null) {
        currentUrl = new URL(String(url), currentUrl.href);
        call("nav.setUrl", { url: currentUrl.href });
      }
    },
    replaceState(state, _unused, url) {
      historyState = state;
      if (url !== undefined && url !== null) {
        currentUrl = new URL(String(url), currentUrl.href);
        call("nav.setUrl", { url: currentUrl.href });
      }
    },
    back() {},
    forward() {},
    go() {},
  });
  const history = Object.assign(Object.create(History.prototype), {
    get length() { return historyLen; },
    get state() { return historyState; },
    scrollRestoration: "auto",
  });

  // ---- Headers, Request, Response, fetch ----
  class Headers {
    constructor(init) {
      this._map = new Map();
      if (!init) return;
      if (init instanceof Headers) {
        for (const [k, v] of init._map) this._map.set(k, v);
      } else if (Array.isArray(init)) {
        for (const [k, v] of init) this.append(k, v);
      } else if (typeof init === "object") {
        for (const k of Object.keys(init)) this.set(k, init[k]);
      }
    }
    append(k, v) {
      const key = String(k).toLowerCase();
      const prev = this._map.get(key);
      this._map.set(key, prev ? `${prev}, ${v}` : String(v));
    }
    delete(k) { this._map.delete(String(k).toLowerCase()); }
    get(k) { const v = this._map.get(String(k).toLowerCase()); return v === undefined ? null : v; }
    has(k) { return this._map.has(String(k).toLowerCase()); }
    set(k, v) { this._map.set(String(k).toLowerCase(), String(v)); }
    entries() { return this._map.entries(); }
    keys() { return this._map.keys(); }
    values() { return this._map.values(); }
    forEach(cb, thisArg) { this._map.forEach((v, k) => cb.call(thisArg, v, k, this)); }
    [Symbol.iterator]() { return this.entries(); }
    _toPairs() { return Array.from(this._map.entries()); }
  }

  class Request {
    constructor(input, init) {
      const o = init || {};
      if (input instanceof Request) {
        this.url = input.url;
        this.method = o.method || input.method;
        this.headers = new Headers(o.headers || input.headers);
        this._body = o.body !== undefined ? o.body : input._body;
      } else {
        this.url = new URL(String(input), location.href).href;
        this.method = (o.method || "GET").toUpperCase();
        this.headers = new Headers(o.headers);
        this._body = o.body !== undefined ? o.body : null;
      }
      this.credentials = o.credentials || "same-origin";
      this.mode = o.mode || "cors";
      this.signal = o.signal || null;
    }
    clone() { return new Request(this); }
  }

  class Response {
    constructor(body, init) {
      const o = init || {};
      this._bodyText = body === null || body === undefined ? "" : String(body);
      this.status = o.status !== undefined ? o.status : 200;
      this.statusText = o.statusText || "";
      this.ok = this.status >= 200 && this.status < 300;
      this.headers = new Headers(o.headers);
      this.url = o.url || "";
      this.redirected = Boolean(o.redirected);
      this.type = "basic";
      this.bodyUsed = false;
    }
    text() {
      this.bodyUsed = true;
      return Promise.resolve(this._bodyText);
    }
    json() {
      this.bodyUsed = true;
      try {
        return Promise.resolve(JSON.parse(this._bodyText));
      } catch (e) {
        return Promise.reject(e);
      }
    }
    arrayBuffer() {
      this.bodyUsed = true;
      return Promise.resolve(new TextEncoder().encode(this._bodyText).buffer);
    }
    blob() {
      this.bodyUsed = true;
      return Promise.resolve(new Blob([this._bodyText], { type: this.headers.get("content-type") || "" }));
    }
    clone() {
      return new Response(this._bodyText, { status: this.status, statusText: this.statusText, headers: this.headers, url: this.url, redirected: this.redirected });
    }
    static json(data, init) {
      const o = Object.assign({}, init);
      const h = new Headers(o.headers);
      if (!h.has("content-type")) h.set("content-type", "application/json");
      o.headers = h;
      return new Response(JSON.stringify(data), o);
    }
  }

  function serializeBody(body) {
    if (body === null || body === undefined) return "";
    if (typeof body === "string") return body;
    if (body instanceof URLSearchParams) return body.toString();
    if (body instanceof Uint8Array) return new TextDecoder().decode(body);
    if (body instanceof ArrayBuffer) return new TextDecoder().decode(new Uint8Array(body));
    return String(body);
  }

  function fetch(input, init) {
    const req = input instanceof Request ? new Request(input, init) : new Request(input, init);
    return new Promise((resolve, reject) => {
      if (req.signal && req.signal.aborted) {
        reject(req.signal.reason || new DOMException("Aborted", "AbortError"));
        return;
      }
      const id = call("net.fetchStart", {
        method: req.method,
        url: req.url,
        headers: req.headers._toPairs(),
        body: serializeBody(req._body),
      });
      pendingFetches.set(id, { resolve, reject });
    });
  }

  // ---- XMLHttpRequest (async + sync) ----
  class XMLHttpRequest extends EventTarget {
    constructor() {
      super();
      this.readyState = 0;
      this.status = 0;
      this.statusText = "";
      this.responseText = "";
      this.response = "";
      this.responseType = "";
      this.responseURL = "";
      this.timeout = 0;
      this.withCredentials = false;
      this._method = "GET";
      this._url = "";
      this._async = true;
      this._reqHeaders = [];
      this._respHeaders = new Headers();
      this.onreadystatechange = null;
      this.onload = null;
      this.onerror = null;
      this.onloadend = null;
      this.upload = new EventTarget();
    }
    open(method, url, isAsync = true) {
      this._method = String(method).toUpperCase();
      this._url = new URL(String(url), location.href).href;
      this._async = Boolean(isAsync);
      this.readyState = 1;
      this.dispatchEvent(new Event("readystatechange"));
    }
    setRequestHeader(k, v) { this._reqHeaders.push([String(k), String(v)]); }
    getResponseHeader(k) { return this._respHeaders.get(k); }
    getAllResponseHeaders() {
      return Array.from(this._respHeaders.entries()).map(([k, v]) => `${k}: ${v}`).join("\r\n");
    }
    overrideMimeType() {}
    abort() { this.readyState = 0; }
    _finish(res) {
      if (res.error) {
        this.readyState = 4;
        this.status = 0;
        this.dispatchEvent(new Event("readystatechange"));
        this.dispatchEvent(new ProgressEvent("error"));
        this.dispatchEvent(new ProgressEvent("loadend"));
        return;
      }
      this.status = res.status;
      this.statusText = res.statusText || "";
      this.responseURL = res.url || this._url;
      this._respHeaders = new Headers(res.headers || []);
      this.responseText = res.body || "";
      if (this.responseType === "json") {
        try { this.response = JSON.parse(this.responseText); } catch { this.response = null; }
      } else {
        this.response = this.responseText;
      }
      this.readyState = 4;
      this.dispatchEvent(new Event("readystatechange"));
      this.dispatchEvent(new ProgressEvent("load"));
      this.dispatchEvent(new ProgressEvent("loadend"));
    }
    send(body) {
      const payload = {
        method: this._method,
        url: this._url,
        headers: this._reqHeaders,
        body: serializeBody(body),
      };
      if (!this._async) {
        const res = call("net.fetchSync", payload);
        this._finish(res || { error: "sync fetch failed" });
        return;
      }
      const id = call("net.fetchStart", payload);
      pendingXhrs.set(id, this);
    }
  }
  XMLHttpRequest.UNSENT = 0;
  XMLHttpRequest.OPENED = 1;
  XMLHttpRequest.HEADERS_RECEIVED = 2;
  XMLHttpRequest.LOADING = 3;
  XMLHttpRequest.DONE = 4;

  // ---- Timers ----
  function scheduleTimer(cb, delay, interval, args) {
    const fn = typeof cb === "function" ? cb : () => (0, eval)(String(cb));
    const ms = Math.max(0, Number(delay) || 0);
    const id = call("timer.set", { delayMs: ms, interval: Boolean(interval) });
    timerCallbacks.set(id, { fn, args, interval: Boolean(interval) });
    return id;
  }
  function clearTimer(id) {
    const n = Number(id);
    if (!Number.isFinite(n)) return;
    timerCallbacks.delete(n);
    call("timer.clear", { id: n });
  }
  function setTimeout(cb, delay, ...args) { return scheduleTimer(cb, delay, false, args); }
  function clearTimeout(id) { clearTimer(id); }
  function setInterval(cb, delay, ...args) { return scheduleTimer(cb, delay, true, args); }
  function clearInterval(id) { clearTimer(id); }
  function requestAnimationFrame(cb) { return scheduleTimer(() => cb(performance.now()), 16, false, []); }
  function cancelAnimationFrame(id) { clearTimer(id); }
  function requestIdleCallback(cb) { return scheduleTimer(() => cb({ didTimeout: false, timeRemaining: () => 50 }), 0, false, []); }
  function cancelIdleCallback(id) { clearTimer(id); }
  function queueMicrotask(cb) { Promise.resolve().then(cb); }

  // ---- Storage (in-memory only) ----
  function createStorage(kind) {
    const ops = {
      get length() { return call("storage.len", { kind }); },
      key(i) { return call("storage.key", { kind, index: Number(i) }); },
      getItem(k) { return call("storage.get", { kind, key: String(k) }); },
      setItem(k, v) { call("storage.set", { kind, key: String(k), value: String(v) }); },
      removeItem(k) { call("storage.remove", { kind, key: String(k) }); },
      clear() { call("storage.clear", { kind }); },
    };
    return new Proxy(ops, {
      get(target, prop) {
        if (typeof prop === "symbol" || prop in target) return target[prop];
        const v = target.getItem(String(prop));
        return v === null ? undefined : v;
      },
      set(target, prop, value) {
        target.setItem(String(prop), String(value));
        return true;
      },
      deleteProperty(target, prop) {
        target.removeItem(String(prop));
        return true;
      },
    });
  }
  const localStorage = createStorage("local");
  const sessionStorage = createStorage("session");

  // ---- Performance ----
  const timeOrigin = cfg.timeOrigin || Date.now();
  const perfEntries = [];
  const performance = {
    timeOrigin,
    now() { return call("perf.now", {}); },
    mark(name) { perfEntries.push({ name: String(name), entryType: "mark", startTime: this.now(), duration: 0 }); },
    measure(name) { perfEntries.push({ name: String(name), entryType: "measure", startTime: this.now(), duration: 0 }); },
    getEntries() { return perfEntries.slice(); },
    getEntriesByName(n) { return perfEntries.filter((e) => e.name === n); },
    getEntriesByType(t) { return perfEntries.filter((e) => e.entryType === t); },
    clearMarks() {},
    clearMeasures() {},
    timing: { navigationStart: Math.floor(timeOrigin) },
    navigation: { type: 0, redirectCount: 0 },
  };

  // ---- Console ----
  function formatArg(a) {
    if (typeof a === "string") return a;
    if (a instanceof Error) return a.stack || a.message;
    try { return JSON.stringify(a); } catch { return String(a); }
  }
  function logLevel(level, args) {
    call("console.log", { level, message: args.map(formatArg).join(" ") });
  }
  const console = {
    log: (...a) => logLevel("log", a),
    info: (...a) => logLevel("info", a),
    warn: (...a) => logLevel("warn", a),
    error: (...a) => logLevel("error", a),
    debug: (...a) => logLevel("debug", a),
    trace: (...a) => logLevel("trace", a),
    dir: (...a) => logLevel("log", a),
    table: (...a) => logLevel("log", a),
    assert: (cond, ...a) => { if (!cond) logLevel("error", ["Assertion failed:", ...a]); },
    time() {},
    timeEnd() {},
    group() {},
    groupCollapsed() {},
    groupEnd() {},
    count() {},
    clear() {},
  };

  // ---- Navigator (100% from Arc<Persona>) ----
  const navigator = {
    userAgent: cfg.userAgent,
    appVersion: cfg.userAgent.replace(/^Mozilla\//, ""),
    appName: "Netscape",
    appCodeName: "Mozilla",
    product: "Gecko",
    productSub: cfg.family === "firefox" ? "20100101" : "20030107",
    vendor: cfg.family === "firefox" ? "" : "Google Inc.",
    vendorSub: "",
    platform: cfg.platform,
    language: cfg.languages[0] || "en-US",
    languages: Object.freeze(cfg.languages.slice()),
    webdriver: false,
    cookieEnabled: true,
    onLine: true,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    maxTouchPoints: 0,
    pdfViewerEnabled: true,
    doNotTrack: null,
    plugins: [],
    mimeTypes: [],
    permissions: {
      query: () => Promise.resolve({ state: "prompt", onchange: null }),
    },
    clipboard: {
      readText: () => Promise.resolve(""),
      writeText: () => Promise.resolve(),
    },
    mediaDevices: {
      enumerateDevices: () => Promise.resolve([]),
    },
    sendBeacon(url, data) {
      fetch(url, { method: "POST", body: data }).catch(() => {});
      return true;
    },
  };
  if (cfg.family === "chrome" && cfg.userAgentData) {
    const uad = cfg.userAgentData;
    navigator.userAgentData = {
      brands: uad.brands,
      mobile: uad.mobile,
      platform: uad.platform,
      getHighEntropyValues: async (hints) => {
        const out = { brands: uad.brands, mobile: uad.mobile, platform: uad.platform };
        for (const h of hints || []) {
          if (h === "architecture") out.architecture = "x86";
          if (h === "bitness") out.bitness = "64";
          if (h === "platformVersion") out.platformVersion = "10.0.0";
          if (h === "fullVersionList") out.fullVersionList = uad.brands;
          if (h === "model") out.model = "";
        }
        return out;
      },
      toJSON() { return { brands: uad.brands, mobile: uad.mobile, platform: uad.platform }; },
    };
  }

  // ---- Screen & Window geometry ----
  const screen = {
    width: 1920,
    height: 1080,
    availWidth: 1920,
    availHeight: 1040,
    colorDepth: 24,
    pixelDepth: 24,
    orientation: { type: "landscape-primary", angle: 0, addEventListener() {}, removeEventListener() {} },
  };

  // ---- Base64, TextEncoder/Decoder, Crypto, Blob, FormData, Observers ----
  function btoa(str) { return call("util.btoa", { input: String(str) }); }
  function atob(str) { return call("util.atob", { input: String(str) }); }

  class TextEncoder {
    constructor() { this.encoding = "utf-8"; }
    encode(str = "") {
      const s = String(str);
      const out = [];
      for (let i = 0; i < s.length; i++) {
        let cp = s.codePointAt(i);
        if (cp > 0xffff) i++;
        if (cp < 0x80) out.push(cp);
        else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
        else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
        else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      }
      return new Uint8Array(out);
    }
  }

  class TextDecoder {
    constructor(label = "utf-8") { this.encoding = String(label).toLowerCase(); }
    decode(input) {
      if (!input) return "";
      const bytes = input instanceof Uint8Array ? input : new Uint8Array(input.buffer || input);
      let out = "";
      let i = 0;
      while (i < bytes.length) {
        const b0 = bytes[i++];
        if (b0 < 0x80) {
          out += String.fromCharCode(b0);
        } else if ((b0 & 0xe0) === 0xc0 && i < bytes.length) {
          const cp = ((b0 & 0x1f) << 6) | (bytes[i++] & 0x3f);
          out += String.fromCharCode(cp);
        } else if ((b0 & 0xf0) === 0xe0 && i + 1 < bytes.length) {
          const cp = ((b0 & 0x0f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f);
          out += String.fromCharCode(cp);
        } else if ((b0 & 0xf8) === 0xf0 && i + 2 < bytes.length) {
          const cp = ((b0 & 0x07) << 18) | ((bytes[i++] & 0x3f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f);
          out += String.fromCodePoint(cp);
        } else {
          out += "\uFFFD";
        }
      }
      return out;
    }
  }

  const crypto = {
    getRandomValues(typedArray) {
      const bytes = call("crypto.randomBytes", { len: typedArray.byteLength });
      const view = new Uint8Array(typedArray.buffer, typedArray.byteOffset, typedArray.byteLength);
      for (let i = 0; i < view.length; i++) view[i] = bytes[i] || 0;
      return typedArray;
    },
    randomUUID() { return call("crypto.uuid", {}); },
    subtle: {},
  };

  class Blob {
    constructor(parts = [], opts = {}) {
      this._text = parts.map((p) => (p instanceof Blob ? p._text : String(p))).join("");
      this.type = opts.type || "";
      this.size = this._text.length;
    }
    text() { return Promise.resolve(this._text); }
    arrayBuffer() { return Promise.resolve(new TextEncoder().encode(this._text).buffer); }
    slice(start, end, type) { return new Blob([this._text.slice(start, end)], { type: type || this.type }); }
  }

  class File extends Blob {
    constructor(parts, name, opts = {}) {
      super(parts, opts);
      this.name = String(name);
      this.lastModified = opts.lastModified || Date.now();
    }
  }

  class FormData {
    constructor() { this._entries = []; }
    append(k, v) { this._entries.push([String(k), v]); }
    delete(k) { this._entries = this._entries.filter(([ek]) => ek !== String(k)); }
    get(k) { const f = this._entries.find(([ek]) => ek === String(k)); return f ? f[1] : null; }
    getAll(k) { return this._entries.filter(([ek]) => ek === String(k)).map(([, v]) => v); }
    has(k) { return this._entries.some(([ek]) => ek === String(k)); }
    set(k, v) { this.delete(k); this.append(k, v); }
    entries() { return this._entries[Symbol.iterator](); }
    [Symbol.iterator]() { return this.entries(); }
  }

  class DOMParser {
    parseFromString(str) {
      const tmp = document.createElement("div");
      tmp.innerHTML = String(str);
      return {
        documentElement: tmp,
        body: tmp,
        querySelector: (s) => tmp.querySelector(s),
        querySelectorAll: (s) => tmp.querySelectorAll(s),
        getElementsByTagName: (t) => tmp.getElementsByTagName(t),
      };
    }
  }

  class XMLSerializer {
    serializeToString(node) { return node && node.outerHTML ? node.outerHTML : String(node || ""); }
  }

  class MutationObserver {
    constructor(cb) { this._cb = cb; }
    observe() {}
    disconnect() {}
    takeRecords() { return []; }
  }
  class ResizeObserver {
    constructor(cb) { this._cb = cb; }
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  class IntersectionObserver {
    constructor(cb) { this._cb = cb; }
    observe() {}
    unobserve() {}
    disconnect() {}
    takeRecords() { return []; }
  }
  class PerformanceObserver {
    constructor(cb) { this._cb = cb; }
    observe() {}
    disconnect() {}
    takeRecords() { return []; }
  }

  function matchMedia(query) {
    return {
      matches: false,
      media: String(query),
      onchange: null,
      addListener() {},
      removeListener() {},
      addEventListener() {},
      removeEventListener() {},
      dispatchEvent() { return true; },
    };
  }

  function getComputedStyle(el) {
    return createStyleProxy(el);
  }

  function getSelection() {
    return { rangeCount: 0, toString: () => "", removeAllRanges() {}, addRange() {} };
  }

  function structuredClone(v) {
    if (v === undefined) return undefined;
    return JSON.parse(JSON.stringify(v));
  }

  // ---- Wire up Document & Window globals ----
  const document = wrapNode(0);
  const windowTarget = new EventTarget();

  Object.assign(globalThis, {
    window: globalThis,
    self: globalThis,
    top: globalThis,
    parent: globalThis,
    frames: globalThis,
    document,
    location,
    history,
    navigator,
    screen,
    localStorage,
    sessionStorage,
    performance,
    console,
    crypto,
    innerWidth: 1920,
    innerHeight: 1080,
    outerWidth: 1920,
    outerHeight: 1080,
    devicePixelRatio: 1,
    scrollX: 0,
    scrollY: 0,
    pageXOffset: 0,
    pageYOffset: 0,
    screenX: 0,
    screenY: 0,
    screenLeft: 0,
    screenTop: 0,
    isSecureContext: currentUrl.protocol === "https:" || currentUrl.hostname === "127.0.0.1" || currentUrl.hostname === "localhost",
    origin: currentUrl.origin,
    scrollTo() {},
    scrollBy() {},
    scroll() {},
    alert() {},
    confirm() { return false; },
    prompt() { return null; },
    focus() {},
    blur() {},
    close() {},
    open() { return null; },
    postMessage(msg, _origin) {
      setTimeout(() => globalThis.dispatchEvent(new MessageEvent("message", { data: msg, origin: location.origin })), 0);
    },
    addEventListener: windowTarget.addEventListener.bind(windowTarget),
    removeEventListener: windowTarget.removeEventListener.bind(windowTarget),
    dispatchEvent: windowTarget.dispatchEvent.bind(windowTarget),
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    queueMicrotask,
    requestAnimationFrame,
    cancelAnimationFrame,
    requestIdleCallback,
    cancelIdleCallback,
    fetch,
    Headers,
    Request,
    Response,
    XMLHttpRequest,
    URL,
    URLSearchParams,
    btoa,
    atob,
    TextEncoder,
    TextDecoder,
    AbortController,
    AbortSignal,
    DOMException,
    Blob,
    File,
    FormData,
    DOMParser,
    XMLSerializer,
    DOMRect,
    DOMTokenList,
    NodeList,
    HTMLCollection,
    Event,
    CustomEvent,
    UIEvent,
    MouseEvent,
    PointerEvent,
    KeyboardEvent,
    FocusEvent,
    InputEvent,
    ErrorEvent,
    MessageEvent,
    ProgressEvent,
    HashChangeEvent,
    PopStateEvent,
    PromiseRejectionEvent,
    EventTarget,
    Node,
    CharacterData,
    Text,
    Comment,
    DocumentType,
    DocumentFragment,
    Element,
    HTMLElement,
    SVGElement,
    HTMLDivElement,
    HTMLSpanElement,
    HTMLParagraphElement,
    HTMLHeadingElement,
    HTMLUListElement,
    HTMLOListElement,
    HTMLLIElement,
    HTMLTableElement,
    HTMLStyleElement,
    HTMLLinkElement,
    HTMLMetaElement,
    HTMLAnchorElement,
    HTMLImageElement,
    HTMLScriptElement,
    HTMLInputElement,
    HTMLTextAreaElement,
    HTMLButtonElement,
    HTMLSelectElement,
    HTMLOptionElement,
    HTMLFormElement,
    HTMLIFrameElement,
    HTMLCanvasElement,
    HTMLTemplateElement,
    Document,
    HTMLDocument,
    Window,
    History,
    Location,
    Navigator,
    Screen,
    Storage,
    Performance,
    Crypto,
    MutationObserver,
    ResizeObserver,
    IntersectionObserver,
    PerformanceObserver,
    matchMedia,
    getComputedStyle,
    getSelection,
    structuredClone,
    CSS: { escape: (s) => String(s).replace(/([^\w-])/g, "\\$1"), supports: () => false },
    Image: function Image(w, h) {
      const img = document.createElement("img");
      if (w !== undefined) img.setAttribute("width", String(w));
      if (h !== undefined) img.setAttribute("height", String(h));
      return img;
    },
    Option: function Option(text, value) {
      const o = document.createElement("option");
      if (text !== undefined) o.textContent = String(text);
      if (value !== undefined) o.setAttribute("value", String(value));
      return o;
    },
  });

  // ---- Private dispatch callback returned to Rust (never exposed on globalThis) ----
  return function dispatch(kind, payloadJson) {
    const payload = payloadJson ? JSON.parse(payloadJson) : {};
    if (kind === "timer.fire") {
      const entry = timerCallbacks.get(payload.id);
      if (!entry) return;
      if (!entry.interval) timerCallbacks.delete(payload.id);
      entry.fn(...entry.args);
    } else if (kind === "net.fetchResolve") {
      const p = pendingFetches.get(payload.id);
      if (p) {
        pendingFetches.delete(payload.id);
        if (payload.error) {
          p.reject(new TypeError(payload.error));
        } else {
          p.resolve(
            new Response(payload.body, {
              status: payload.status,
              statusText: payload.statusText,
              headers: payload.headers,
              url: payload.url,
              redirected: payload.redirected,
            })
          );
        }
        return;
      }
      const xhr = pendingXhrs.get(payload.id);
      if (xhr) {
        pendingXhrs.delete(payload.id);
        xhr._finish(payload);
      }
    } else if (kind === "lifecycle.setReadyState") {
      readyState = payload.state;
      document.dispatchEvent(new Event("readystatechange"));
    } else if (kind === "lifecycle.domContentLoaded") {
      readyState = "interactive";
      document.dispatchEvent(new Event("readystatechange"));
      const ev = new Event("DOMContentLoaded", { bubbles: true });
      document.dispatchEvent(ev);
    } else if (kind === "lifecycle.load") {
      readyState = "complete";
      document.dispatchEvent(new Event("readystatechange"));
      globalThis.dispatchEvent(new Event("load"));
    } else if (kind === "script.setCurrent") {
      currentScriptId = payload.id;
    } else if (kind === "script.fireEvent") {
      const node = wrapNode(payload.id);
      if (node) node.dispatchEvent(new Event(payload.event));
    }
  };
};
