"""In-page instrumentation, installed with ``context.add_init_script`` before any page script.

The hooks record **who** touched a payment or personal-data field and **where** scripts sent
data. They never record a field value or a request body: values stay in the page, and bodies
are matched against the run's canary in Python and then discarded.

- Property getters on ``HTMLInputElement/HTMLTextAreaElement/HTMLSelectElement.prototype
  .value`` and the ``FormData`` constructor record field reads for watched fields.
- Wrappers on ``fetch``, ``XMLHttpRequest.send``, ``navigator.sendBeacon``,
  ``WebSocket.send``, the ``src`` setters (and ``setAttribute('src')``) of images and scripts,
  ``HTMLFormElement.submit``, ``postMessage`` and ``EventSource`` record outgoing calls.
- The calling scripts come from ``new Error().stack`` (the distinct script URLs on the stack,
  innermost first). ``eval``'d code is attributed to the script that evaluated it. The hooks
  use the original ``Error`` and, while they take the stack, reset ``Error.stackTraceLimit``
  and ``Error.prepareStackTrace``, so a page can't hide or forge its frames by setting them.
  If the page has locked those properties, the call is recorded with no scripts (unattributed,
  which the detector never treats as authorized).

The log lives behind a per-capture random property name. A page could still find the hooks
(any instrumentation can be detected); the network layer is the ground truth for canary
matches and can't be hidden from.
"""

from __future__ import annotations

import json
from collections.abc import Iterable

PAYMENT_KINDS = frozenset({"pan", "cvc", "expiry", "cardholder"})
PII_KINDS = frozenset({"email", "name", "postcode", "phone", "address"})
FIELD_KINDS = tuple(sorted(PAYMENT_KINDS | PII_KINDS))
CANARY_FOR_KIND = {
    "pan": "pan",
    "cvc": "cvc",
    "expiry": "expiry",
    "cardholder": "name",
    "name": "name",
    "email": "email",
    "postcode": "postcode",
    "phone": "phone",
}
"""Which canary value Blink types into a field of each kind (``address`` is left empty)."""

# Shared by the hooks and the autofill locator: attributes only, never values.
CLASSIFY_JS = r"""
const BLINK_AUTOCOMPLETE = {
  'cc-number': 'pan', 'cc-csc': 'cvc', 'cc-exp': 'expiry', 'cc-exp-month': 'expiry',
  'cc-exp-year': 'expiry', 'cc-name': 'cardholder', 'cc-given-name': 'cardholder',
  'cc-family-name': 'cardholder', 'email': 'email', 'name': 'name', 'given-name': 'name',
  'family-name': 'name', 'postal-code': 'postcode', 'tel': 'phone', 'tel-national': 'phone',
  'street-address': 'address', 'address-line1': 'address', 'address-line2': 'address',
};
const BLINK_NAME_RULES = [
  [/card.?num|cc.?num|credit.?card|\bpan\b|cardno/i, 'pan'],
  [/\bcvc|cvv|\bcsc\b|security.?code|card.?code/i, 'cvc'],
  [/\bexp(iry|iration)?\b|exp.?date|cc.?exp|valid.?thru/i, 'expiry'],
  [/name.?on.?card|card.?holder|cc.?name/i, 'cardholder'],
  [/e.?mail/i, 'email'],
  [/post.?code|postal|\bzip/i, 'postcode'],
  [/phone|\btel\b|mobile/i, 'phone'],
];
const BLINK_CARD_KINDS = new Set(['pan', 'cvc', 'expiry', 'cardholder']);
const BLINK_SKIP_TYPES = new Set(['hidden', 'submit', 'button', 'reset', 'image', 'checkbox',
  'radio', 'file', 'range', 'color']);
const blinkKindOf = (el, extra) => {
  if (!el || !el.getAttribute) return null;
  const tag = (el.tagName || '').toLowerCase();
  if (tag !== 'input' && tag !== 'textarea' && tag !== 'select') return null;
  const type = (el.getAttribute('type') || 'text').toLowerCase();
  if (tag === 'input' && BLINK_SKIP_TYPES.has(type)) return null;
  for (const rule of extra) {
    try { if (el.matches(rule.selector)) return rule.kind; } catch (e) { /* bad selector */ }
  }
  const tokens = (el.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/);
  for (let i = tokens.length - 1; i >= 0; i--) {
    if (BLINK_AUTOCOMPLETE[tokens[i]]) return BLINK_AUTOCOMPLETE[tokens[i]];
  }
  const label = [el.getAttribute('name'), el.id, el.getAttribute('data-elements-stable-field-name')]
    .filter(Boolean).join(' ');
  // Card fields first: card forms often use type="tel" for the number and CVC (WooCommerce's
  // card form does, with autocomplete="off" on the CVC), which must not make them phone fields.
  for (const [pattern, kind] of BLINK_NAME_RULES) {
    if (BLINK_CARD_KINDS.has(kind) && pattern.test(label)) return kind;
  }
  if (type === 'email') return 'email';
  if (type === 'tel') return 'phone';
  for (const [pattern, kind] of BLINK_NAME_RULES) {
    if (pattern.test(label)) return kind;
  }
  return null;
};
const blinkDescribe = (el) => {
  const tag = (el.tagName || 'input').toLowerCase();
  const ac = el.getAttribute('autocomplete');
  const name = el.getAttribute('name');
  if (ac && ac !== 'on' && ac !== 'off') return `${tag}[autocomplete=${ac}]`;
  if (name) return `${tag}[name=${name}]`;
  if (el.id) return `${tag}#${el.id}`;
  return tag;
};
"""

HOOKS_JS = r"""
(() => {
  const KEY = __KEY__;
  const EXTRA = __EXTRA__;
  if (Object.prototype.hasOwnProperty.call(window, KEY)) return;
  __CLASSIFY__
  const MAX = 500;
  const reads = new Map();
  const sends = new Map();
  const kinds = new WeakMap();
  const frameUrl = () => { try { return location.href.split(/[?#]/)[0]; } catch (e) { return ''; } };
  const NativeError = Error;
  const ownDesc = Object.getOwnPropertyDescriptor;
  const defineProp = Object.defineProperty;
  // The stack text with the page's stackTraceLimit / prepareStackTrace set aside; null when
  // the page locked them (then the frames can't be trusted).
  const rawStack = () => {
    const saved = [ownDesc(NativeError, 'stackTraceLimit'), ownDesc(NativeError, 'prepareStackTrace')];
    let text = null;
    try {
      NativeError.stackTraceLimit = 30;
      NativeError.prepareStackTrace = undefined;
      if (NativeError.stackTraceLimit === 30 && NativeError.prepareStackTrace === undefined) {
        const stack = (new NativeError()).stack;
        text = typeof stack === 'string' ? stack : null;
      }
    } catch (e) {
      text = null;
    } finally {
      const names = ['stackTraceLimit', 'prepareStackTrace'];
      for (let i = 0; i < 2; i++) {
        try {
          if (saved[i]) defineProp(NativeError, names[i], saved[i]);
          else delete NativeError[names[i]];
        } catch (e) { /* locked: leave it */ }
      }
    }
    return text;
  };
  const callers = () => {
    const raw = rawStack();
    if (raw === null) return {urls: [], evaluated: false};
    const stack = raw.split('\n').slice(1);
    const urls = [];
    let evaluated = false;
    for (const line of stack) {
      if (line.includes('eval at')) evaluated = true;
      const found = line.match(/((?:https?|blob|file):\/\/?[^\s()]+?):\d+:\d+/);
      if (found && !urls.includes(found[1])) urls.push(found[1]);
      if (urls.length >= 6) break;
    }
    return {urls, evaluated};
  };
  const kindOf = (el) => {
    if (kinds.has(el)) return kinds.get(el);
    let kind = null;
    try { kind = blinkKindOf(el, EXTRA); } catch (e) { kind = null; }
    if (el && typeof el === 'object') kinds.set(el, kind);
    return kind;
  };
  const noteRead = (el, kind, via) => {
    const who = callers();
    const key = [blinkDescribe(el), kind, via, who.evaluated, who.urls.join(' ')].join('|');
    const entry = reads.get(key);
    if (entry) { entry.count += 1; return; }
    if (reads.size >= MAX) return;
    reads.set(key, {field: blinkDescribe(el), kind, via, scripts: who.urls,
      evaluated: who.evaluated, frame: frameUrl(), count: 1, t: Math.round(performance.now())});
  };
  const resolve = (url) => {
    try { return new URL(String(url), location.href).href; } catch (e) { return String(url); }
  };
  const noteSend = (api, url) => {
    const who = callers();
    const dest = resolve(url);
    const key = [api, dest.split(/[?#]/)[0], who.evaluated, who.urls.join(' ')].join('|');
    const entry = sends.get(key);
    if (entry) { entry.count += 1; return; }
    if (sends.size >= MAX) return;
    sends.set(key, {api, url: dest, scripts: who.urls, evaluated: who.evaluated,
      frame: frameUrl(), count: 1, t: Math.round(performance.now())});
  };
  const quiet = (fn) => { try { fn(); } catch (e) { /* never break the page */ } };
  const disguise = (wrapper, original) => {
    quiet(() => Object.defineProperty(wrapper, 'toString', {
      value: function toString() { return Function.prototype.toString.call(original); },
      configurable: true, writable: true,
    }));
    quiet(() => Object.defineProperty(wrapper, 'name', {value: original.name, configurable: true}));
    return wrapper;
  };

  // -- field reads ---------------------------------------------------------------------------
  for (const Cls of [window.HTMLInputElement, window.HTMLTextAreaElement, window.HTMLSelectElement]) {
    if (!Cls) continue;
    const desc = Object.getOwnPropertyDescriptor(Cls.prototype, 'value');
    if (!desc || !desc.get) continue;
    const get = desc.get;
    Object.defineProperty(Cls.prototype, 'value', {
      configurable: true, enumerable: desc.enumerable, set: desc.set,
      get: disguise(function () {
        quiet(() => { const kind = kindOf(this); if (kind) noteRead(this, kind, 'value'); });
        return get.call(this);
      }, get),
    });
  }
  if (window.FormData) {
    const Original = window.FormData;
    const Wrapped = function FormData(form, submitter) {
      quiet(() => {
        if (form && form.elements) {
          for (const el of Array.from(form.elements)) {
            const kind = kindOf(el);
            if (kind) noteRead(el, kind, 'FormData');
          }
        }
      });
      return Reflect.construct(Original, arguments, new.target || Wrapped);
    };
    Wrapped.prototype = Original.prototype;
    quiet(() => Object.setPrototypeOf(Wrapped, Original));
    window.FormData = disguise(Wrapped, Original);
  }

  // -- outgoing calls ------------------------------------------------------------------------
  if (window.fetch) {
    const original = window.fetch;
    window.fetch = disguise(function fetch(input, init) {
      quiet(() => noteSend('fetch', input && input.url ? input.url : input));
      return original.apply(this, arguments);
    }, original);
  }
  if (window.XMLHttpRequest) {
    const proto = window.XMLHttpRequest.prototype;
    const originalOpen = proto.open, originalSend = proto.send;
    const targets = new WeakMap();
    proto.open = disguise(function open(method, url) {
      quiet(() => targets.set(this, url));
      return originalOpen.apply(this, arguments);
    }, originalOpen);
    proto.send = disguise(function send(body) {
      quiet(() => noteSend('xhr', targets.get(this) || ''));
      return originalSend.apply(this, arguments);
    }, originalSend);
  }
  if (window.Navigator && Navigator.prototype.sendBeacon) {
    const original = Navigator.prototype.sendBeacon;
    Navigator.prototype.sendBeacon = disguise(function sendBeacon(url, data) {
      quiet(() => noteSend('sendBeacon', url));
      return original.apply(this, arguments);
    }, original);
  }
  if (window.WebSocket) {
    const original = WebSocket.prototype.send;
    WebSocket.prototype.send = disguise(function send(data) {
      quiet(() => noteSend('websocket', this.url));
      return original.apply(this, arguments);
    }, original);
  }
  for (const [Cls, api] of [[window.HTMLImageElement, 'img.src'], [window.HTMLScriptElement, 'script.src']]) {
    if (!Cls) continue;
    const desc = Object.getOwnPropertyDescriptor(Cls.prototype, 'src');
    if (!desc || !desc.set) continue;
    const set = desc.set;
    Object.defineProperty(Cls.prototype, 'src', {
      configurable: true, enumerable: desc.enumerable, get: desc.get,
      set: disguise(function (value) { quiet(() => noteSend(api, value)); return set.call(this, value); }, set),
    });
  }
  if (window.Element) {
    const original = Element.prototype.setAttribute;
    Element.prototype.setAttribute = disguise(function setAttribute(name, value) {
      quiet(() => {
        const tag = (this.tagName || '').toLowerCase();
        if (String(name).toLowerCase() === 'src' && (tag === 'img' || tag === 'script')) {
          noteSend(tag + '.src', value);
        }
      });
      return original.apply(this, arguments);
    }, original);
  }
  if (window.HTMLFormElement) {
    const original = HTMLFormElement.prototype.submit;
    HTMLFormElement.prototype.submit = disguise(function submit() {
      quiet(() => noteSend('form.submit', this.action || location.href));
      return original.apply(this, arguments);
    }, original);
  }
  {
    const original = window.postMessage;
    window.postMessage = disguise(function postMessage(message, targetOrigin) {
      quiet(() => {
        const target = typeof targetOrigin === 'string' ? targetOrigin
          : (targetOrigin && targetOrigin.targetOrigin) || '/';
        noteSend('postMessage', target === '*' ? '*' : target);
      });
      return original.apply(this, arguments);
    }, original);
  }
  if (window.EventSource) {
    const Original = window.EventSource;
    const Wrapped = function EventSource(url, options) {
      quiet(() => noteSend('EventSource', url));
      return Reflect.construct(Original, arguments, new.target || Wrapped);
    };
    Wrapped.prototype = Original.prototype;
    window.EventSource = disguise(Wrapped, Original);
  }

  Object.defineProperty(window, KEY, {
    value: () => JSON.stringify({reads: Array.from(reads.values()), sends: Array.from(sends.values())}),
    enumerable: false, configurable: false, writable: false,
  });
})();
"""

# Lists the watched, fillable fields of a document (attributes only), in document order.
FIELDS_JS = r"""
(extra) => {
  __CLASSIFY__
  const all = Array.from(document.querySelectorAll('input, textarea'));
  return all.map((el, index) => {
    const kind = blinkKindOf(el, extra);
    if (!kind) return null;
    const r = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    const visible = r.width > 2 && r.height > 2 && cs.visibility !== 'hidden' && cs.display !== 'none';
    return {index, kind, visible, field: blinkDescribe(el),
      disabled: !!el.disabled, readonly: !!el.readOnly};
  }).filter(Boolean);
}
"""


def hooks_script(key: str, extra_fields: Iterable[tuple[str, str]] = ()) -> str:
    """The init script for one capture; ``key`` is the random log property name."""
    extra = [{"selector": s, "kind": k} for s, k in extra_fields]
    return (
        HOOKS_JS.replace("__CLASSIFY__", CLASSIFY_JS)
        .replace("__KEY__", json.dumps(key))
        .replace("__EXTRA__", json.dumps(extra))
    )


def fields_script() -> str:
    return FIELDS_JS.replace("__CLASSIFY__", CLASSIFY_JS)
