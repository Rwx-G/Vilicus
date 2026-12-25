// node_modules/@lit/reactive-element/css-tag.js
/**
 * @license
 * Copyright 2019 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
var t = globalThis;
var e = t.ShadowRoot && (void 0 === t.ShadyCSS || t.ShadyCSS.nativeShadow) && "adoptedStyleSheets" in Document.prototype && "replace" in CSSStyleSheet.prototype;
var s = /* @__PURE__ */ Symbol();
var o = /* @__PURE__ */ new WeakMap();
var n = class {
  constructor(t3, e4, o5) {
    if (this._$cssResult$ = true, o5 !== s) throw Error("CSSResult is not constructable. Use `unsafeCSS` or `css` instead.");
    this.cssText = t3, this.t = e4;
  }
  get styleSheet() {
    let t3 = this.o;
    const s4 = this.t;
    if (e && void 0 === t3) {
      const e4 = void 0 !== s4 && 1 === s4.length;
      e4 && (t3 = o.get(s4)), void 0 === t3 && ((this.o = t3 = new CSSStyleSheet()).replaceSync(this.cssText), e4 && o.set(s4, t3));
    }
    return t3;
  }
  toString() {
    return this.cssText;
  }
};
var r = (t3) => new n("string" == typeof t3 ? t3 : t3 + "", void 0, s);
var i = (t3, ...e4) => {
  const o5 = 1 === t3.length ? t3[0] : e4.reduce((e5, s4, o6) => e5 + ((t4) => {
    if (true === t4._$cssResult$) return t4.cssText;
    if ("number" == typeof t4) return t4;
    throw Error("Value passed to 'css' function must be a 'css' function result: " + t4 + ". Use 'unsafeCSS' to pass non-literal values, but take care to ensure page security.");
  })(s4) + t3[o6 + 1], t3[0]);
  return new n(o5, t3, s);
};
var S = (s4, o5) => {
  if (e) s4.adoptedStyleSheets = o5.map((t3) => t3 instanceof CSSStyleSheet ? t3 : t3.styleSheet);
  else for (const e4 of o5) {
    const o6 = document.createElement("style"), n4 = t.litNonce;
    void 0 !== n4 && o6.setAttribute("nonce", n4), o6.textContent = e4.cssText, s4.appendChild(o6);
  }
};
var c = e ? (t3) => t3 : (t3) => t3 instanceof CSSStyleSheet ? ((t4) => {
  let e4 = "";
  for (const s4 of t4.cssRules) e4 += s4.cssText;
  return r(e4);
})(t3) : t3;

// node_modules/@lit/reactive-element/reactive-element.js
/**
 * @license
 * Copyright 2017 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
var { is: i2, defineProperty: e2, getOwnPropertyDescriptor: h, getOwnPropertyNames: r2, getOwnPropertySymbols: o2, getPrototypeOf: n2 } = Object;
var a = globalThis;
var c2 = a.trustedTypes;
var l = c2 ? c2.emptyScript : "";
var p = a.reactiveElementPolyfillSupport;
var d = (t3, s4) => t3;
var u = { toAttribute(t3, s4) {
  switch (s4) {
    case Boolean:
      t3 = t3 ? l : null;
      break;
    case Object:
    case Array:
      t3 = null == t3 ? t3 : JSON.stringify(t3);
  }
  return t3;
}, fromAttribute(t3, s4) {
  let i5 = t3;
  switch (s4) {
    case Boolean:
      i5 = null !== t3;
      break;
    case Number:
      i5 = null === t3 ? null : Number(t3);
      break;
    case Object:
    case Array:
      try {
        i5 = JSON.parse(t3);
      } catch (t4) {
        i5 = null;
      }
  }
  return i5;
} };
var f = (t3, s4) => !i2(t3, s4);
var b = { attribute: true, type: String, converter: u, reflect: false, useDefault: false, hasChanged: f };
Symbol.metadata ??= /* @__PURE__ */ Symbol("metadata"), a.litPropertyMetadata ??= /* @__PURE__ */ new WeakMap();
var y = class extends HTMLElement {
  static addInitializer(t3) {
    this._$Ei(), (this.l ??= []).push(t3);
  }
  static get observedAttributes() {
    return this.finalize(), this._$Eh && [...this._$Eh.keys()];
  }
  static createProperty(t3, s4 = b) {
    if (s4.state && (s4.attribute = false), this._$Ei(), this.prototype.hasOwnProperty(t3) && ((s4 = Object.create(s4)).wrapped = true), this.elementProperties.set(t3, s4), !s4.noAccessor) {
      const i5 = /* @__PURE__ */ Symbol(), h3 = this.getPropertyDescriptor(t3, i5, s4);
      void 0 !== h3 && e2(this.prototype, t3, h3);
    }
  }
  static getPropertyDescriptor(t3, s4, i5) {
    const { get: e4, set: r4 } = h(this.prototype, t3) ?? { get() {
      return this[s4];
    }, set(t4) {
      this[s4] = t4;
    } };
    return { get: e4, set(s5) {
      const h3 = e4?.call(this);
      r4?.call(this, s5), this.requestUpdate(t3, h3, i5);
    }, configurable: true, enumerable: true };
  }
  static getPropertyOptions(t3) {
    return this.elementProperties.get(t3) ?? b;
  }
  static _$Ei() {
    if (this.hasOwnProperty(d("elementProperties"))) return;
    const t3 = n2(this);
    t3.finalize(), void 0 !== t3.l && (this.l = [...t3.l]), this.elementProperties = new Map(t3.elementProperties);
  }
  static finalize() {
    if (this.hasOwnProperty(d("finalized"))) return;
    if (this.finalized = true, this._$Ei(), this.hasOwnProperty(d("properties"))) {
      const t4 = this.properties, s4 = [...r2(t4), ...o2(t4)];
      for (const i5 of s4) this.createProperty(i5, t4[i5]);
    }
    const t3 = this[Symbol.metadata];
    if (null !== t3) {
      const s4 = litPropertyMetadata.get(t3);
      if (void 0 !== s4) for (const [t4, i5] of s4) this.elementProperties.set(t4, i5);
    }
    this._$Eh = /* @__PURE__ */ new Map();
    for (const [t4, s4] of this.elementProperties) {
      const i5 = this._$Eu(t4, s4);
      void 0 !== i5 && this._$Eh.set(i5, t4);
    }
    this.elementStyles = this.finalizeStyles(this.styles);
  }
  static finalizeStyles(s4) {
    const i5 = [];
    if (Array.isArray(s4)) {
      const e4 = new Set(s4.flat(1 / 0).reverse());
      for (const s5 of e4) i5.unshift(c(s5));
    } else void 0 !== s4 && i5.push(c(s4));
    return i5;
  }
  static _$Eu(t3, s4) {
    const i5 = s4.attribute;
    return false === i5 ? void 0 : "string" == typeof i5 ? i5 : "string" == typeof t3 ? t3.toLowerCase() : void 0;
  }
  constructor() {
    super(), this._$Ep = void 0, this.isUpdatePending = false, this.hasUpdated = false, this._$Em = null, this._$Ev();
  }
  _$Ev() {
    this._$ES = new Promise((t3) => this.enableUpdating = t3), this._$AL = /* @__PURE__ */ new Map(), this._$E_(), this.requestUpdate(), this.constructor.l?.forEach((t3) => t3(this));
  }
  addController(t3) {
    (this._$EO ??= /* @__PURE__ */ new Set()).add(t3), void 0 !== this.renderRoot && this.isConnected && t3.hostConnected?.();
  }
  removeController(t3) {
    this._$EO?.delete(t3);
  }
  _$E_() {
    const t3 = /* @__PURE__ */ new Map(), s4 = this.constructor.elementProperties;
    for (const i5 of s4.keys()) this.hasOwnProperty(i5) && (t3.set(i5, this[i5]), delete this[i5]);
    t3.size > 0 && (this._$Ep = t3);
  }
  createRenderRoot() {
    const t3 = this.shadowRoot ?? this.attachShadow(this.constructor.shadowRootOptions);
    return S(t3, this.constructor.elementStyles), t3;
  }
  connectedCallback() {
    this.renderRoot ??= this.createRenderRoot(), this.enableUpdating(true), this._$EO?.forEach((t3) => t3.hostConnected?.());
  }
  enableUpdating(t3) {
  }
  disconnectedCallback() {
    this._$EO?.forEach((t3) => t3.hostDisconnected?.());
  }
  attributeChangedCallback(t3, s4, i5) {
    this._$AK(t3, i5);
  }
  _$ET(t3, s4) {
    const i5 = this.constructor.elementProperties.get(t3), e4 = this.constructor._$Eu(t3, i5);
    if (void 0 !== e4 && true === i5.reflect) {
      const h3 = (void 0 !== i5.converter?.toAttribute ? i5.converter : u).toAttribute(s4, i5.type);
      this._$Em = t3, null == h3 ? this.removeAttribute(e4) : this.setAttribute(e4, h3), this._$Em = null;
    }
  }
  _$AK(t3, s4) {
    const i5 = this.constructor, e4 = i5._$Eh.get(t3);
    if (void 0 !== e4 && this._$Em !== e4) {
      const t4 = i5.getPropertyOptions(e4), h3 = "function" == typeof t4.converter ? { fromAttribute: t4.converter } : void 0 !== t4.converter?.fromAttribute ? t4.converter : u;
      this._$Em = e4;
      const r4 = h3.fromAttribute(s4, t4.type);
      this[e4] = r4 ?? this._$Ej?.get(e4) ?? r4, this._$Em = null;
    }
  }
  requestUpdate(t3, s4, i5, e4 = false, h3) {
    if (void 0 !== t3) {
      const r4 = this.constructor;
      if (false === e4 && (h3 = this[t3]), i5 ??= r4.getPropertyOptions(t3), !((i5.hasChanged ?? f)(h3, s4) || i5.useDefault && i5.reflect && h3 === this._$Ej?.get(t3) && !this.hasAttribute(r4._$Eu(t3, i5)))) return;
      this.C(t3, s4, i5);
    }
    false === this.isUpdatePending && (this._$ES = this._$EP());
  }
  C(t3, s4, { useDefault: i5, reflect: e4, wrapped: h3 }, r4) {
    i5 && !(this._$Ej ??= /* @__PURE__ */ new Map()).has(t3) && (this._$Ej.set(t3, r4 ?? s4 ?? this[t3]), true !== h3 || void 0 !== r4) || (this._$AL.has(t3) || (this.hasUpdated || i5 || (s4 = void 0), this._$AL.set(t3, s4)), true === e4 && this._$Em !== t3 && (this._$Eq ??= /* @__PURE__ */ new Set()).add(t3));
  }
  async _$EP() {
    this.isUpdatePending = true;
    try {
      await this._$ES;
    } catch (t4) {
      Promise.reject(t4);
    }
    const t3 = this.scheduleUpdate();
    return null != t3 && await t3, !this.isUpdatePending;
  }
  scheduleUpdate() {
    return this.performUpdate();
  }
  performUpdate() {
    if (!this.isUpdatePending) return;
    if (!this.hasUpdated) {
      if (this.renderRoot ??= this.createRenderRoot(), this._$Ep) {
        for (const [t5, s5] of this._$Ep) this[t5] = s5;
        this._$Ep = void 0;
      }
      const t4 = this.constructor.elementProperties;
      if (t4.size > 0) for (const [s5, i5] of t4) {
        const { wrapped: t5 } = i5, e4 = this[s5];
        true !== t5 || this._$AL.has(s5) || void 0 === e4 || this.C(s5, void 0, i5, e4);
      }
    }
    let t3 = false;
    const s4 = this._$AL;
    try {
      t3 = this.shouldUpdate(s4), t3 ? (this.willUpdate(s4), this._$EO?.forEach((t4) => t4.hostUpdate?.()), this.update(s4)) : this._$EM();
    } catch (s5) {
      throw t3 = false, this._$EM(), s5;
    }
    t3 && this._$AE(s4);
  }
  willUpdate(t3) {
  }
  _$AE(t3) {
    this._$EO?.forEach((t4) => t4.hostUpdated?.()), this.hasUpdated || (this.hasUpdated = true, this.firstUpdated(t3)), this.updated(t3);
  }
  _$EM() {
    this._$AL = /* @__PURE__ */ new Map(), this.isUpdatePending = false;
  }
  get updateComplete() {
    return this.getUpdateComplete();
  }
  getUpdateComplete() {
    return this._$ES;
  }
  shouldUpdate(t3) {
    return true;
  }
  update(t3) {
    this._$Eq &&= this._$Eq.forEach((t4) => this._$ET(t4, this[t4])), this._$EM();
  }
  updated(t3) {
  }
  firstUpdated(t3) {
  }
};
y.elementStyles = [], y.shadowRootOptions = { mode: "open" }, y[d("elementProperties")] = /* @__PURE__ */ new Map(), y[d("finalized")] = /* @__PURE__ */ new Map(), p?.({ ReactiveElement: y }), (a.reactiveElementVersions ??= []).push("2.1.2");

// node_modules/lit-html/lit-html.js
/**
 * @license
 * Copyright 2017 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
var t2 = globalThis;
var i3 = (t3) => t3;
var s2 = t2.trustedTypes;
var e3 = s2 ? s2.createPolicy("lit-html", { createHTML: (t3) => t3 }) : void 0;
var h2 = "$lit$";
var o3 = `lit$${Math.random().toFixed(9).slice(2)}$`;
var n3 = "?" + o3;
var r3 = `<${n3}>`;
var l2 = document;
var c3 = () => l2.createComment("");
var a2 = (t3) => null === t3 || "object" != typeof t3 && "function" != typeof t3;
var u2 = Array.isArray;
var d2 = (t3) => u2(t3) || "function" == typeof t3?.[Symbol.iterator];
var f2 = "[ 	\n\f\r]";
var v = /<(?:(!--|\/[^a-zA-Z])|(\/?[a-zA-Z][^>\s]*)|(\/?$))/g;
var _ = /-->/g;
var m = />/g;
var p2 = RegExp(`>|${f2}(?:([^\\s"'>=/]+)(${f2}*=${f2}*(?:[^ 	
\f\r"'\`<>=]|("|')|))|$)`, "g");
var g = /'/g;
var $ = /"/g;
var y2 = /^(?:script|style|textarea|title)$/i;
var x = (t3) => (i5, ...s4) => ({ _$litType$: t3, strings: i5, values: s4 });
var b2 = x(1);
var w = x(2);
var T = x(3);
var E = /* @__PURE__ */ Symbol.for("lit-noChange");
var A = /* @__PURE__ */ Symbol.for("lit-nothing");
var C = /* @__PURE__ */ new WeakMap();
var P = l2.createTreeWalker(l2, 129);
function V(t3, i5) {
  if (!u2(t3) || !t3.hasOwnProperty("raw")) throw Error("invalid template strings array");
  return void 0 !== e3 ? e3.createHTML(i5) : i5;
}
var N = (t3, i5) => {
  const s4 = t3.length - 1, e4 = [];
  let n4, l3 = 2 === i5 ? "<svg>" : 3 === i5 ? "<math>" : "", c4 = v;
  for (let i6 = 0; i6 < s4; i6++) {
    const s5 = t3[i6];
    let a3, u3, d3 = -1, f3 = 0;
    for (; f3 < s5.length && (c4.lastIndex = f3, u3 = c4.exec(s5), null !== u3); ) f3 = c4.lastIndex, c4 === v ? "!--" === u3[1] ? c4 = _ : void 0 !== u3[1] ? c4 = m : void 0 !== u3[2] ? (y2.test(u3[2]) && (n4 = RegExp("</" + u3[2], "g")), c4 = p2) : void 0 !== u3[3] && (c4 = p2) : c4 === p2 ? ">" === u3[0] ? (c4 = n4 ?? v, d3 = -1) : void 0 === u3[1] ? d3 = -2 : (d3 = c4.lastIndex - u3[2].length, a3 = u3[1], c4 = void 0 === u3[3] ? p2 : '"' === u3[3] ? $ : g) : c4 === $ || c4 === g ? c4 = p2 : c4 === _ || c4 === m ? c4 = v : (c4 = p2, n4 = void 0);
    const x2 = c4 === p2 && t3[i6 + 1].startsWith("/>") ? " " : "";
    l3 += c4 === v ? s5 + r3 : d3 >= 0 ? (e4.push(a3), s5.slice(0, d3) + h2 + s5.slice(d3) + o3 + x2) : s5 + o3 + (-2 === d3 ? i6 : x2);
  }
  return [V(t3, l3 + (t3[s4] || "<?>") + (2 === i5 ? "</svg>" : 3 === i5 ? "</math>" : "")), e4];
};
var S2 = class _S {
  constructor({ strings: t3, _$litType$: i5 }, e4) {
    let r4;
    this.parts = [];
    let l3 = 0, a3 = 0;
    const u3 = t3.length - 1, d3 = this.parts, [f3, v2] = N(t3, i5);
    if (this.el = _S.createElement(f3, e4), P.currentNode = this.el.content, 2 === i5 || 3 === i5) {
      const t4 = this.el.content.firstChild;
      t4.replaceWith(...t4.childNodes);
    }
    for (; null !== (r4 = P.nextNode()) && d3.length < u3; ) {
      if (1 === r4.nodeType) {
        if (r4.hasAttributes()) for (const t4 of r4.getAttributeNames()) if (t4.endsWith(h2)) {
          const i6 = v2[a3++], s4 = r4.getAttribute(t4).split(o3), e5 = /([.?@])?(.*)/.exec(i6);
          d3.push({ type: 1, index: l3, name: e5[2], strings: s4, ctor: "." === e5[1] ? I : "?" === e5[1] ? L : "@" === e5[1] ? z : H }), r4.removeAttribute(t4);
        } else t4.startsWith(o3) && (d3.push({ type: 6, index: l3 }), r4.removeAttribute(t4));
        if (y2.test(r4.tagName)) {
          const t4 = r4.textContent.split(o3), i6 = t4.length - 1;
          if (i6 > 0) {
            r4.textContent = s2 ? s2.emptyScript : "";
            for (let s4 = 0; s4 < i6; s4++) r4.append(t4[s4], c3()), P.nextNode(), d3.push({ type: 2, index: ++l3 });
            r4.append(t4[i6], c3());
          }
        }
      } else if (8 === r4.nodeType) if (r4.data === n3) d3.push({ type: 2, index: l3 });
      else {
        let t4 = -1;
        for (; -1 !== (t4 = r4.data.indexOf(o3, t4 + 1)); ) d3.push({ type: 7, index: l3 }), t4 += o3.length - 1;
      }
      l3++;
    }
  }
  static createElement(t3, i5) {
    const s4 = l2.createElement("template");
    return s4.innerHTML = t3, s4;
  }
};
function M(t3, i5, s4 = t3, e4) {
  if (i5 === E) return i5;
  let h3 = void 0 !== e4 ? s4._$Co?.[e4] : s4._$Cl;
  const o5 = a2(i5) ? void 0 : i5._$litDirective$;
  return h3?.constructor !== o5 && (h3?._$AO?.(false), void 0 === o5 ? h3 = void 0 : (h3 = new o5(t3), h3._$AT(t3, s4, e4)), void 0 !== e4 ? (s4._$Co ??= [])[e4] = h3 : s4._$Cl = h3), void 0 !== h3 && (i5 = M(t3, h3._$AS(t3, i5.values), h3, e4)), i5;
}
var R = class {
  constructor(t3, i5) {
    this._$AV = [], this._$AN = void 0, this._$AD = t3, this._$AM = i5;
  }
  get parentNode() {
    return this._$AM.parentNode;
  }
  get _$AU() {
    return this._$AM._$AU;
  }
  u(t3) {
    const { el: { content: i5 }, parts: s4 } = this._$AD, e4 = (t3?.creationScope ?? l2).importNode(i5, true);
    P.currentNode = e4;
    let h3 = P.nextNode(), o5 = 0, n4 = 0, r4 = s4[0];
    for (; void 0 !== r4; ) {
      if (o5 === r4.index) {
        let i6;
        2 === r4.type ? i6 = new k(h3, h3.nextSibling, this, t3) : 1 === r4.type ? i6 = new r4.ctor(h3, r4.name, r4.strings, this, t3) : 6 === r4.type && (i6 = new Z(h3, this, t3)), this._$AV.push(i6), r4 = s4[++n4];
      }
      o5 !== r4?.index && (h3 = P.nextNode(), o5++);
    }
    return P.currentNode = l2, e4;
  }
  p(t3) {
    let i5 = 0;
    for (const s4 of this._$AV) void 0 !== s4 && (void 0 !== s4.strings ? (s4._$AI(t3, s4, i5), i5 += s4.strings.length - 2) : s4._$AI(t3[i5])), i5++;
  }
};
var k = class _k {
  get _$AU() {
    return this._$AM?._$AU ?? this._$Cv;
  }
  constructor(t3, i5, s4, e4) {
    this.type = 2, this._$AH = A, this._$AN = void 0, this._$AA = t3, this._$AB = i5, this._$AM = s4, this.options = e4, this._$Cv = e4?.isConnected ?? true;
  }
  get parentNode() {
    let t3 = this._$AA.parentNode;
    const i5 = this._$AM;
    return void 0 !== i5 && 11 === t3?.nodeType && (t3 = i5.parentNode), t3;
  }
  get startNode() {
    return this._$AA;
  }
  get endNode() {
    return this._$AB;
  }
  _$AI(t3, i5 = this) {
    t3 = M(this, t3, i5), a2(t3) ? t3 === A || null == t3 || "" === t3 ? (this._$AH !== A && this._$AR(), this._$AH = A) : t3 !== this._$AH && t3 !== E && this._(t3) : void 0 !== t3._$litType$ ? this.$(t3) : void 0 !== t3.nodeType ? this.T(t3) : d2(t3) ? this.k(t3) : this._(t3);
  }
  O(t3) {
    return this._$AA.parentNode.insertBefore(t3, this._$AB);
  }
  T(t3) {
    this._$AH !== t3 && (this._$AR(), this._$AH = this.O(t3));
  }
  _(t3) {
    this._$AH !== A && a2(this._$AH) ? this._$AA.nextSibling.data = t3 : this.T(l2.createTextNode(t3)), this._$AH = t3;
  }
  $(t3) {
    const { values: i5, _$litType$: s4 } = t3, e4 = "number" == typeof s4 ? this._$AC(t3) : (void 0 === s4.el && (s4.el = S2.createElement(V(s4.h, s4.h[0]), this.options)), s4);
    if (this._$AH?._$AD === e4) this._$AH.p(i5);
    else {
      const t4 = new R(e4, this), s5 = t4.u(this.options);
      t4.p(i5), this.T(s5), this._$AH = t4;
    }
  }
  _$AC(t3) {
    let i5 = C.get(t3.strings);
    return void 0 === i5 && C.set(t3.strings, i5 = new S2(t3)), i5;
  }
  k(t3) {
    u2(this._$AH) || (this._$AH = [], this._$AR());
    const i5 = this._$AH;
    let s4, e4 = 0;
    for (const h3 of t3) e4 === i5.length ? i5.push(s4 = new _k(this.O(c3()), this.O(c3()), this, this.options)) : s4 = i5[e4], s4._$AI(h3), e4++;
    e4 < i5.length && (this._$AR(s4 && s4._$AB.nextSibling, e4), i5.length = e4);
  }
  _$AR(t3 = this._$AA.nextSibling, s4) {
    for (this._$AP?.(false, true, s4); t3 !== this._$AB; ) {
      const s5 = i3(t3).nextSibling;
      i3(t3).remove(), t3 = s5;
    }
  }
  setConnected(t3) {
    void 0 === this._$AM && (this._$Cv = t3, this._$AP?.(t3));
  }
};
var H = class {
  get tagName() {
    return this.element.tagName;
  }
  get _$AU() {
    return this._$AM._$AU;
  }
  constructor(t3, i5, s4, e4, h3) {
    this.type = 1, this._$AH = A, this._$AN = void 0, this.element = t3, this.name = i5, this._$AM = e4, this.options = h3, s4.length > 2 || "" !== s4[0] || "" !== s4[1] ? (this._$AH = Array(s4.length - 1).fill(new String()), this.strings = s4) : this._$AH = A;
  }
  _$AI(t3, i5 = this, s4, e4) {
    const h3 = this.strings;
    let o5 = false;
    if (void 0 === h3) t3 = M(this, t3, i5, 0), o5 = !a2(t3) || t3 !== this._$AH && t3 !== E, o5 && (this._$AH = t3);
    else {
      const e5 = t3;
      let n4, r4;
      for (t3 = h3[0], n4 = 0; n4 < h3.length - 1; n4++) r4 = M(this, e5[s4 + n4], i5, n4), r4 === E && (r4 = this._$AH[n4]), o5 ||= !a2(r4) || r4 !== this._$AH[n4], r4 === A ? t3 = A : t3 !== A && (t3 += (r4 ?? "") + h3[n4 + 1]), this._$AH[n4] = r4;
    }
    o5 && !e4 && this.j(t3);
  }
  j(t3) {
    t3 === A ? this.element.removeAttribute(this.name) : this.element.setAttribute(this.name, t3 ?? "");
  }
};
var I = class extends H {
  constructor() {
    super(...arguments), this.type = 3;
  }
  j(t3) {
    this.element[this.name] = t3 === A ? void 0 : t3;
  }
};
var L = class extends H {
  constructor() {
    super(...arguments), this.type = 4;
  }
  j(t3) {
    this.element.toggleAttribute(this.name, !!t3 && t3 !== A);
  }
};
var z = class extends H {
  constructor(t3, i5, s4, e4, h3) {
    super(t3, i5, s4, e4, h3), this.type = 5;
  }
  _$AI(t3, i5 = this) {
    if ((t3 = M(this, t3, i5, 0) ?? A) === E) return;
    const s4 = this._$AH, e4 = t3 === A && s4 !== A || t3.capture !== s4.capture || t3.once !== s4.once || t3.passive !== s4.passive, h3 = t3 !== A && (s4 === A || e4);
    e4 && this.element.removeEventListener(this.name, this, s4), h3 && this.element.addEventListener(this.name, this, t3), this._$AH = t3;
  }
  handleEvent(t3) {
    "function" == typeof this._$AH ? this._$AH.call(this.options?.host ?? this.element, t3) : this._$AH.handleEvent(t3);
  }
};
var Z = class {
  constructor(t3, i5, s4) {
    this.element = t3, this.type = 6, this._$AN = void 0, this._$AM = i5, this.options = s4;
  }
  get _$AU() {
    return this._$AM._$AU;
  }
  _$AI(t3) {
    M(this, t3);
  }
};
var B = t2.litHtmlPolyfillSupport;
B?.(S2, k), (t2.litHtmlVersions ??= []).push("3.3.3");
var D = (t3, i5, s4) => {
  const e4 = s4?.renderBefore ?? i5;
  let h3 = e4._$litPart$;
  if (void 0 === h3) {
    const t4 = s4?.renderBefore ?? null;
    e4._$litPart$ = h3 = new k(i5.insertBefore(c3(), t4), t4, void 0, s4 ?? {});
  }
  return h3._$AI(t3), h3;
};

// node_modules/lit-element/lit-element.js
/**
 * @license
 * Copyright 2017 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
var s3 = globalThis;
var i4 = class extends y {
  constructor() {
    super(...arguments), this.renderOptions = { host: this }, this._$Do = void 0;
  }
  createRenderRoot() {
    const t3 = super.createRenderRoot();
    return this.renderOptions.renderBefore ??= t3.firstChild, t3;
  }
  update(t3) {
    const r4 = this.render();
    this.hasUpdated || (this.renderOptions.isConnected = this.isConnected), super.update(t3), this._$Do = D(r4, this.renderRoot, this.renderOptions);
  }
  connectedCallback() {
    super.connectedCallback(), this._$Do?.setConnected(true);
  }
  disconnectedCallback() {
    super.disconnectedCallback(), this._$Do?.setConnected(false);
  }
  render() {
    return E;
  }
};
i4._$litElement$ = true, i4["finalized"] = true, s3.litElementHydrateSupport?.({ LitElement: i4 });
var o4 = s3.litElementPolyfillSupport;
o4?.({ LitElement: i4 });
(s3.litElementVersions ??= []).push("4.2.2");

// node_modules/lit-html/is-server.js
/**
 * @license
 * Copyright 2022 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */

// ../doc/assets/logo-dark.svg
var logo_dark_default = "/assets/logo-dark-OJ33Y3AE.svg";

// ../doc/assets/logo.svg
var logo_default = "/assets/logo-ZCW4GVCT.svg";

// src/api/client-api.generated.ts
var routes = {
  /** What anybody who reaches the instance may know of it, before a sign-in. */
  instance: { method: "GET", path: "/api/v1/instance", takesId: false, changesState: false, inSession: false },
  /** Begins a login. The server keeps nothing of it. */
  loginChallenge: { method: "POST", path: "/api/v1/login/challenge", takesId: false, changesState: false, inSession: false },
  /** Gives a paired device, by its id, what it signs to log its member in. */
  deviceNonce: { method: "GET", path: "/api/v1/login/device", takesId: true, changesState: false, inSession: false },
  /** Logs a member in, on a device that is paired with them. The session is in a cookie no script reads. */
  login: { method: "POST", path: "/api/v1/login", takesId: false, changesState: true, inSession: false },
  /** Who is logged in. It does not make the session last longer. */
  session: { method: "GET", path: "/api/v1/session", takesId: false, changesState: false, inSession: true },
  /**
   * The id that the device signs in each request of the session. It is another after each passkey the member uses in
   * it, and the one before is good for this question alone, until the new one is used.
   */
  sessionId: { method: "GET", path: "/api/v1/session/id", takesId: false, changesState: false, inSession: true },
  /**
   * Opens the stream of the changes that the member may read, as server-sent events: the data of each is one
   * answer. It is the one stream of the session, and does not make the session last longer.
   */
  changes: { method: "GET", path: "/api/v1/changes", takesId: false, changesState: false, inSession: true },
  /** Begins the proof that the member of the session is still there. The server keeps nothing of it. */
  proofChallenge: { method: "POST", path: "/api/v1/session/proof/challenge", takesId: false, changesState: false, inSession: true },
  /** Proves it, and the session goes on. */
  prove: { method: "POST", path: "/api/v1/session/proof", takesId: false, changesState: true, inSession: true },
  /** Logs out. */
  logout: { method: "POST", path: "/api/v1/logout", takesId: false, changesState: true, inSession: true },
  /** Confirms a request that waits for it, which the server then executes. */
  stepUp: { method: "POST", path: "/api/v1/step-up", takesId: false, changesState: true, inSession: true },
  /**
   * Where the links of external content lead, which a client shows beside the frame of the content, and what the
   * frame is asked for with.
   */
  externalLinks: { method: "GET", path: "/api/v1/external-content", takesId: true, changesState: false, inSession: true }
};
var signing = {
  counterHeader: "x-vilicus-counter",
  signatureHeader: "x-vilicus-signature",
  requestDomain: "vilicus/v1/req",
  possessionDomain: "vilicus/v1/device-pop",
  sessionDomain: "vilicus/v1/session"
};
var byItself = "by-itself";

// src/api/values.ts
var UINT64_END = 2n ** 64n;
var ALPHABET = { alphabet: "base64url" };
function newCallId() {
  return crypto.randomUUID();
}
function base64UrlFromBytes(bytes) {
  return bytes.toBase64({ ...ALPHABET, omitPadding: true });
}
function bytesFromBase64Url(text2) {
  const bytes = Uint8Array.fromBase64(text2, ALPHABET);
  if (base64UrlFromBytes(bytes) !== text2) {
    throw new RangeError("not base64url without padding");
  }
  return bytes;
}

// src/signed.ts
var encoder = new TextEncoder();
function joined(...parts) {
  let size = 0;
  for (const part of parts) {
    size += part.length;
  }
  const all = new Uint8Array(size);
  let end = 0;
  for (const part of parts) {
    all.set(part, end);
    end += part.length;
  }
  return all;
}
function sized(part) {
  const size = new Uint8Array(4);
  new DataView(size.buffer).setUint32(0, part.length);
  return joined(size, part);
}
function requestBytes(session, counter, method, path, bodyHash) {
  const count = new Uint8Array(8);
  new DataView(count.buffer).setBigUint64(0, counter);
  return joined(
    encoder.encode(signing.requestDomain),
    session,
    count,
    sized(encoder.encode(method)),
    sized(encoder.encode(path)),
    bodyHash
  );
}
function openingBytes(device, nonce) {
  const id = Uint8Array.fromHex(device.replaceAll("-", ""));
  return joined(encoder.encode(signing.sessionDomain), id, nonce);
}

// src/device.ts
var STORE = "kept";
var TURN_MS = 2e4;
var STORE_MS = 1e4;
var ALGORITHM = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
var LATE = "TimeoutError";
function opened(late) {
  return new Promise((resolve, reject) => {
    const opening2 = indexedDB.open("vilicus", 1);
    late.addEventListener("abort", () => {
      reject(late.reason);
    });
    opening2.addEventListener("upgradeneeded", () => {
      opening2.result.createObjectStore(STORE);
    });
    opening2.addEventListener("success", () => {
      if (late.aborted) {
        opening2.result.close();
      }
      resolve(opening2.result);
    });
    opening2.addEventListener("error", () => {
      reject(opening2.error);
    });
  });
}
async function inStore(mode, act) {
  const late = AbortSignal.timeout(STORE_MS);
  const database = await opened(late);
  try {
    return await new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE, mode);
      let isOver = false;
      const asked = act(transaction.objectStore(STORE));
      transaction.addEventListener("complete", () => {
        isOver = true;
        resolve(asked.result);
      });
      transaction.addEventListener("abort", () => {
        isOver = true;
        reject(transaction.error);
      });
      late.addEventListener("abort", () => {
        if (!isOver) {
          reject(late.reason);
          transaction.abort();
        }
      });
    });
  } finally {
    database.close();
  }
}
var unkept = (error) => ({
  kind: "unsigned",
  why: error instanceof DOMException && error.name === LATE ? "busy" : "no_storage"
});
var kept = {
  device: () => inStore("readonly", (store) => store.get("device")),
  session: () => inStore("readonly", (store) => store.get("session")),
  keepDevice: (device) => inStore("readwrite", (store) => store.put(device, "device")),
  keepSession: (session) => inStore("readwrite", (store) => store.put(session, "session"))
};
var digestOf = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
async function signatureOf(key, bytes) {
  return base64UrlFromBytes(new Uint8Array(await crypto.subtle.sign(ALGORITHM, key, bytes)));
}
async function alone(act) {
  if (navigator.locks === void 0) {
    return { kind: "unsigned", why: "too_old" };
  }
  let hasBegun = false;
  try {
    return await navigator.locks.request("vilicus-session", { signal: AbortSignal.timeout(TURN_MS) }, () => {
      hasBegun = true;
      return act();
    });
  } catch (error) {
    if (hasBegun) {
      throw error;
    }
    return { kind: "unsigned", why: "busy" };
  }
}
async function sign(method, path, body) {
  try {
    const [device, session] = [await kept.device(), await kept.session()];
    if (device === void 0 || session === void 0) {
      return { kind: "unsigned", why: device === void 0 ? "not_paired" : "no_session" };
    }
    const counter = session.counter + 1n;
    await kept.keepSession({ ...session, counter });
    const bodyHash = await digestOf(new TextEncoder().encode(body));
    const bytes = requestBytes(bytesFromBase64Url(session.id), counter, method, path, bodyHash);
    return {
      kind: "signed",
      signature: [
        [signing.counterHeader, counter.toString()],
        [signing.signatureHeader, await signatureOf(device.key, bytes)]
      ]
    };
  } catch (error) {
    return unkept(error);
  }
}
function inTurn(act) {
  const renew = async (id) => {
    await kept.keepSession({ id, counter: 0n });
  };
  return alone(() => act({ sign, renew }));
}
async function ownDevice() {
  try {
    const device = await kept.device();
    return device === void 0 ? { kind: "unsigned", why: "not_paired" } : { kind: "paired", id: device.id };
  } catch (error) {
    return unkept(error);
  }
}
async function proofFor({ token, nonce }) {
  const { id, key } = await kept.device();
  return { device: id, token, signature: await signatureOf(key, openingBytes(id, bytesFromBase64Url(nonce))) };
}
function openSession(login, idOf) {
  return alone(async () => {
    const result = await login();
    const id = idOf(result);
    if (id !== null) {
      await kept.keepSession({ id, counter: 0n });
    }
    return result;
  });
}

// src/api/request.ts
var ANSWER_MS = 5e4;
var NEW_ID_MS = 1e4;
var never = new AbortController().signal;
var OPEN_MS = 5e3;
async function inTime(time, act) {
  const late = new AbortController();
  const timer = setTimeout(() => {
    late.abort();
  }, time);
  try {
    return await act(late.signal);
  } finally {
    clearTimeout(timer);
  }
}
var within = (signal, time) => AbortSignal.any([signal, AbortSignal.timeout(time)]);
function read(route, isAnswer, ...id) {
  return readUntil(never, route, isAnswer, ...id);
}
function readUntil(signal, route, isAnswer, ...id) {
  return ask(route, [route.path, ...id].join("/"), null, isAnswer, signal);
}
function readAgain(signal, route, isAnswer, ...id) {
  return ask(route, `${[route.path, ...id].join("/")}?${byItself}`, null, isAnswer, signal);
}
async function openStream({ method, path }, signal) {
  let isLate = false;
  try {
    const sent = await inTurn(
      (turn) => inTime(OPEN_MS, (late) => {
        late.addEventListener("abort", () => {
          isLate = true;
        });
        const both = AbortSignal.any([signal, late]);
        return sendInTurn(turn, method, `${path}?${byItself}`, null, () => both);
      })
    );
    if (sent.kind === "unsigned") {
      return { kind: sent.why === "busy" ? "unavailable" : "refused" };
    }
    const { response } = sent;
    if (response.ok && response.body !== null) {
      return { kind: "open", body: response.body };
    }
    const error = await response.json();
    return { kind: isApiError(error) && error.retry_class === "not_retryable" ? "refused" : "unavailable" };
  } catch {
    return { kind: isLate ? "no_head" : "unavailable" };
  }
}
async function change(route, body, isAnswer, callId = newCallId()) {
  const call = { call_id: callId, body };
  const outcome = await ask(route, route.path, JSON.stringify(call), isAnswer, never);
  return outcome.kind === "refused" && outcome.error.code === "request.replayed" ? { kind: "no_answer" } : outcome;
}
async function sendInTurn(turn, method, path, json, limit) {
  const send = (signature) => sendOnce(method, path, json, signature, limit());
  let mayRepeat = json === null;
  let mayRenew = path !== routes.sessionId.path;
  for (; ; ) {
    const signed = await turn.sign(method, path, json ?? "");
    if (signed.kind === "unsigned") {
      return signed;
    }
    const response = await send(signed.signature);
    const code = response.ok ? null : await codeOf(response);
    if (code === "request.replayed" && mayRepeat) {
      mayRepeat = false;
    } else if (code === "session.renewed" && mayRenew) {
      mayRenew = false;
      const { sessionId } = routes;
      const told = await sendInTurn(turn, sessionId.method, sessionId.path, null, limit);
      if (told.kind === "unsigned" || !told.response.ok) {
        return told;
      }
      await turn.renew(sessionIdIn(await told.response.json()));
    } else {
      return { kind: "sent", response };
    }
  }
}
async function useNewId(turn) {
  const { method, path } = routes.session;
  try {
    await inTime(NEW_ID_MS, (late) => sendInTurn(turn, method, path, null, () => late));
  } catch {
  }
}
var bringsPasskey = (path) => path === routes.prove.path || path === routes.stepUp.path;
async function codeOf(response) {
  const body = await response.clone().json();
  return isApiError(body) ? body.code : null;
}
function sessionIdIn(value) {
  if (!isSessionId(value)) {
    throw new RangeError("no id of a session");
  }
  return value.session;
}
function sendOnce(method, path, json, signature, signal) {
  return fetch(path, {
    headers: json === null ? [...signature] : [["content-type", "application/json"], ...signature],
    body: json,
    method,
    cache: "no-store",
    redirect: "error",
    signal
  });
}
async function ask({ method, inSession }, path, json, isAnswer, signal) {
  const limit = () => within(signal, ANSWER_MS);
  try {
    const sent = inSession ? await inTurn(async (turn) => {
      const answered = await sendInTurn(turn, method, path, json, limit);
      if (answered.kind === "sent" && bringsPasskey(path)) {
        await useNewId(turn);
      }
      return answered;
    }) : { kind: "sent", response: await sendOnce(method, path, json, [], limit()) };
    if (sent.kind === "unsigned") {
      return sent;
    }
    const { response } = sent;
    const body = await response.json();
    if (response.ok) {
      return isAnswer(body) ? { kind: "answered", answer: body } : { kind: "no_answer" };
    }
    return isApiError(body) ? { kind: "refused", error: body } : { kind: "no_answer" };
  } catch {
    return { kind: "no_answer" };
  }
}
function isInstanceState(value) {
  return hasFields(value) && typeof value["bootstrap_complete"] === "boolean";
}
function isLoginChallenge(value) {
  return hasFields(value) && typeof value["token"] === "string" && typeof value["challenge"] === "string" && typeof value["rp_id"] === "string" && typeof value["timeout_seconds"] === "number";
}
function isSessionState(value) {
  return hasFields(value) && typeof value["member"] === "string" && typeof value["proof_minutes"] === "number";
}
function isDeviceNonce(value) {
  return hasFields(value) && typeof value["token"] === "string" && typeof value["nonce"] === "string";
}
function isLoggedIn(value) {
  return hasFields(value) && typeof value["session"] === "string" && isSessionState(value["state"]);
}
function isSessionId(value) {
  return hasFields(value) && typeof value["session"] === "string";
}
function isChanged(value) {
  return hasFields(value) && typeof value["everything"] === "boolean" && Array.isArray(value["records"]) && value["records"].every(
    (record) => hasFields(record) && typeof record["id"] === "string" && typeof record["version"] === "string"
  );
}
function isLogoutScope(value) {
  return hasFields(value) && value["kind"] === "this_session";
}
function isApiError(value) {
  return hasFields(value) && typeof value["code"] === "string" && typeof value["message_key"] === "string" && typeof value["retry_class"] === "string";
}
function hasFields(value) {
  return typeof value === "object" && value !== null;
}

// src/api/events.ts
var LONGEST = 64 * 1024;
var DATA = "data: ";
var Events = class {
  decoder = new TextDecoder("utf-8", { fatal: true });
  rest = "";
  /** The data of the events that end in `bytes`. Throws when they are none that the Gateway writes. */
  endedBy(bytes) {
    const events = (this.rest + this.decoder.decode(bytes, { stream: true })).split("\n\n");
    this.rest = events.pop() ?? "";
    if (this.rest.length > LONGEST) {
      throw new RangeError("an event without an end");
    }
    return events.filter((one) => !one.startsWith(":")).map((one) => {
      if (!one.startsWith(DATA) || one.includes("\n")) {
        throw new RangeError("no event of the Gateway");
      }
      return one.slice(DATA.length);
    });
  }
};

// src/changes.ts
var NAME = "vilicus-changes";
var POLL_MS = 3e4;
var SPREAD_MS = 5e3;
var FIRST_MS = 1e4;
var NO_HEAD_MS = 5 * 6e4;
var SILENCE_MS = 5e4;
var UNHEARD_MS = 6e4;
var EVERYTHING = { everything: true, records: [] };
var listeners = /* @__PURE__ */ new Set();
var others = new BroadcastChannel(NAME);
var isSignedIn = false;
var following = null;
var opening = (signal) => openStream(routes.changes, signal);
function whenChanged(listener) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
function followChanges(isOne) {
  isSignedIn = isOne;
  settle();
}
addEventListener("visibilitychange", settle);
function settle() {
  if (!isSignedIn || document.hidden) {
    following?.abort();
    following = null;
  } else if (following === null) {
    following = new AbortController();
    void follow(following.signal, opening);
  }
}
function tell(changed) {
  for (const listener of listeners) {
    listener(changed);
  }
}
function pass(changed) {
  tell(changed);
  others.postMessage(changed);
}
async function follow(signal, opening2) {
  const held = () => hold(signal, opening2);
  const wasFree = await navigator.locks.request(NAME, { ifAvailable: true }, async (lock) => {
    if (lock !== null) {
      await held();
    }
    return lock !== null;
  });
  if (wasFree || signal.aborted) {
    return;
  }
  tell(EVERYTHING);
  const isHolder = new AbortController();
  listen(AbortSignal.any([signal, isHolder.signal]));
  try {
    await navigator.locks.request(NAME, { signal }, () => {
      isHolder.abort();
      return held();
    });
  } catch {
  }
}
function listen(signal) {
  let timer;
  const readAfter = (time) => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      tell(EVERYTHING);
      readAfter(POLL_MS);
    }, time);
  };
  readAfter(UNHEARD_MS);
  signal.addEventListener("abort", () => {
    clearTimeout(timer);
  });
  others.addEventListener(
    "message",
    ({ data }) => {
      readAfter(UNHEARD_MS);
      if (isChanged(data)) {
        tell(data);
      }
    },
    { signal }
  );
}
async function hold(signal, opening2) {
  let isTroubled = false;
  let mayOpenFrom = performance.now();
  while (!signal.aborted) {
    let began = performance.now();
    const came = began < mayOpenFrom ? "unavailable" : await readStream(signal, opening2);
    if (came === "lasted" || came === "brief" && !isTroubled) {
      isTroubled = came === "brief";
      await pause(Math.random() * SPREAD_MS, signal);
      continue;
    }
    if (came === "no_head") {
      mayOpenFrom = performance.now() + NO_HEAD_MS;
    }
    if (!isTroubled && came !== "refused") {
      const wait = Math.random() * POLL_MS;
      await pause(wait, signal);
      began += wait;
    }
    if (came !== "brief" && !signal.aborted) {
      pass(EVERYTHING);
    }
    isTroubled = true;
    await pause(began + POLL_MS - performance.now(), signal);
  }
}
async function readStream(signal, opening2) {
  const silence = new AbortController();
  let timer;
  const hear = (time) => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      silence.abort();
    }, time);
  };
  let begun = null;
  try {
    const opened2 = await opening2(AbortSignal.any([signal, silence.signal]));
    if (opened2.kind !== "open") {
      return opened2.kind;
    }
    hear(FIRST_MS);
    const [reader, events] = [opened2.body.getReader(), new Events()];
    for (; ; ) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      for (const data of events.endedBy(value)) {
        const changed = JSON.parse(data);
        if (!isChanged(changed)) {
          throw new RangeError("no notice");
        }
        begun ??= performance.now();
        pass(changed);
      }
      if (begun !== null) {
        hear(SILENCE_MS);
        others.postMessage(null);
      }
    }
  } catch {
  } finally {
    clearTimeout(timer);
    silence.abort();
  }
  if (begun === null) {
    return "unavailable";
  }
  return performance.now() - begun < POLL_MS ? "brief" : "lasted";
}
function pause(time, signal) {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    const timer = setTimeout(() => {
      resolve();
    }, time);
    signal.addEventListener("abort", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

// src/component.ts
var Component = class extends i4 {
  relabel = new MutationObserver(() => {
    this.requestUpdate();
  });
  connectedCallback() {
    super.connectedCallback();
    this.relabel.observe(document.documentElement, { attributeFilter: ["lang"] });
    this.requestUpdate();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.relabel.disconnect();
  }
};

// src/controls.ts
var controls = i`
  /* A word may be longer than a small screen with large letters is wide. Not every browser hyphenates one that
     begins with a capital, so titles and buttons are sized to hold theirs. */
  h1,
  p,
  button {
    overflow-wrap: anywhere;
  }
  h1 {
    margin: 0 0 0.75rem;
    font-size: min(14vw, clamp(1.625rem, 1.3rem + 1.6vw, 2.25rem));
    line-height: 1.2;
    text-wrap: balance;
  }
  p {
    margin: 0 0 0.75rem;
    hyphens: auto;
  }
  .quiet {
    color: var(--quiet);
  }
  button {
    min-height: 2.75rem;
    margin-top: 0.75rem;
    padding: 0.5rem min(1.25rem, 6vw);
    border: 1px solid transparent;
    border-radius: 0.375rem;
    background: var(--accent);
    color: var(--on-accent);
    font: inherit;
    font-weight: 600;
    cursor: pointer;
  }
  button:hover {
    background: var(--accent-hover);
  }
  h1:focus {
    outline: none;
  }
  button:focus-visible {
    outline: 0.1875rem solid var(--focus);
    outline-offset: 0.1875rem;
  }
`;

// src/language.ts
var languages = ["en", "fr"];
function language() {
  const { lang } = document.documentElement;
  return isLanguage(lang) ? lang : languages[0];
}
function isLanguage(value) {
  return languages.some((each) => each === value);
}

// src/text/en.ts
var en = {
  "name": "Vilicus",
  "page.title": "{page:text} - Vilicus",
  "page.loading": "Vilicus is loading. If this page does not change, reload it. It needs JavaScript and an up-to-date browser.",
  "page.not_found": "Page not found",
  "not_found.explanation": "There is nothing at this address.",
  "not_found.home": "Go to the home page",
  "instance.asking": "One moment",
  "instance.asking.explanation": "Waiting for Vilicus to answer.",
  "instance.not_set_up": "Setup is not finished",
  "instance.not_set_up.explanation": "Vilicus has no administrator yet. The person who installed it has to finish the setup.",
  "instance.unreachable": "Vilicus is not answering",
  "instance.unreachable.explanation": "Check that this device is on the household network and that the server is on.",
  "instance.unavailable": "Vilicus is not available",
  "instance.failed": "Something went wrong",
  "instance.asks_again": {
    by: "seconds",
    cases: {
      one: "This page tries again by itself after {seconds:number} second.",
      other: "This page tries again by itself after {seconds:number} seconds."
    }
  },
  "session.signed_out": "You are not signed in",
  "session.signed_out.explanation": "Sign in with the passkey you have for Vilicus.",
  "session.signed_in": "You are signed in",
  "session.signed_in.explanation": "This version of Vilicus has nothing more to show yet.",
  "session.proof_every": {
    by: "minutes",
    cases: {
      one: "Vilicus asks for your passkey again every {minutes:number} minute.",
      other: "Vilicus asks for your passkey again every {minutes:number} minutes."
    }
  },
  "session.proof_every.hours": {
    by: "hours",
    cases: {
      one: "Vilicus asks for your passkey again every {hours:number} hour.",
      other: "Vilicus asks for your passkey again every {hours:number} hours."
    }
  },
  "session.unproven": "Is it still you?",
  "session.unproven.explanation": "Vilicus asks for your passkey again from time to time, so that nobody else goes on in your place.",
  "session.lost": "You have to sign in again",
  "device.not_paired": "Vilicus does not know this browser",
  "device.not_paired.explanation": "Vilicus opens only in a browser that is paired with it. If you have paired one, use it in its usual window, not a private one. If its data was cleared, it has to be paired again. This version of Vilicus cannot do that yet.",
  "device.no_storage": "This browser keeps nothing for Vilicus",
  "device.no_storage.explanation": "Vilicus needs to keep a key in this browser. Allow this site to store data in the settings of the browser, then reload the page.",
  "device.busy": "Vilicus is waiting for another tab",
  "device.busy.explanation": "Another tab of Vilicus in this browser is still waiting for an answer. Close the tabs you do not need, then try again.",
  "device.too_old": "This browser is too old for Vilicus",
  "device.too_old.explanation": "Update this browser, or use another one that is paired with Vilicus.",
  "sign_in.failed": "Signing in did not work",
  "passkey.asking": "Follow what your device asks.",
  "passkey.not_given": "Your device gave no passkey. You cancelled, it took too long, or this device has no passkey for Vilicus.",
  "passkey.other_address": "Passkeys do not work at this address. Use the one you got from the person who installed Vilicus.",
  "passkey.none": "This browser does not support passkeys. Use an up-to-date browser.",
  "confirm.waiting": "Confirm with your passkey",
  "confirm.waiting.explanation": "Nothing is done until you confirm.",
  "confirm.unreadable": "Vilicus cannot show this action",
  "confirm.unreadable.explanation": "This page cannot tell what there is to confirm, so nothing was done. Reload the page and start again.",
  "confirm.done": "Done",
  "confirm.done.explanation": "You confirmed, and Vilicus did it.",
  "confirm.not_done": "This was not done",
  "confirm.in_doubt": "Check whether this was done",
  "action.sign_in": "Sign in with a passkey",
  "action.sign_out": "Sign out",
  "action.prove": "Continue with a passkey",
  "action.confirm": "Confirm with a passkey",
  "action.show_again": "Show again",
  "action.next": "Show the next action",
  "text.foreign": "{words:text}",
  "text.empty": "This text is empty.",
  "content.asking": "Waiting for the content.",
  "content.frame": "Content from outside the household",
  "content.stranger": "Somebody outside the household wrote what is in this box. Nothing in it comes from Vilicus.",
  "content.frame_empty": "If the frame stays empty, show the content again.",
  "content.no_frame": "Vilicus cannot show this content: a part of the server is not running. The person who installed Vilicus can start it.",
  "content.cut": "Part of this content cannot be shown.",
  "content.links": "Where the links in this content lead",
  "content.links.explanation": "Vilicus made this list. The links cannot be opened here. To open one, read its address, then copy it and paste it at the top of a new browser tab.",
  "content.links.missing": "This content has more links than this list shows.",
  "content.link.says": "The content says:",
  "content.link.words": "{words:text}",
  "content.link.no_text": "A link without text",
  "content.link.web": "Website",
  "content.link.mail": "Email address",
  "content.link.phone": "Phone number",
  "content.link.script": "Not a website",
  "content.link.app": "For another app, not a website",
  "content.link.incomplete": "Not a complete address",
  "content.link.too_long": "An address too long to show",
  "content.link.runs": "Do not use this address: it can start a program, or run something in your browser.",
  "content.link.user": "What is before the @ does not say where this leads. The website is the one named above.",
  "content.link.long_name": "Look at the end of this name, in dark letters: only the end says whose website it is.",
  "content.link.lookalike": "This name is written in code because it has accents or letters of another alphabet. It can imitate a name you know.",
  "content.link.copy": "Copy the address",
  "content.link.copied": "Address copied",
  "content.link.not_copied": "The address was not copied. Select it, then copy it yourself.",
  "action.again": "Try again",
  "action.again.busy": "Trying again",
  "error.retryable": "Vilicus could not answer your request. Try again in a moment.",
  "error.not_retryable": "Vilicus refused this request. Trying again will not help.",
  "error.unknown_outcome": "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.gateway.bad_host": "Vilicus does not answer at this address. Use the one you got from the person who installed it.",
  "error.gateway.other_host": "Vilicus does not answer at this address. Use the one you got from the person who installed it.",
  "error.gateway.cross_site": "Vilicus takes this request from its own pages only. Reload the page.",
  "error.gateway.not_found": "Vilicus did not find what this page needs. Reload it.",
  "error.gateway.method_not_allowed": "Vilicus refused this request. Reload the page.",
  "error.gateway.query_refused": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_refused": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_invalid": "Vilicus could not read what this page sent. Copy what you typed, then reload the page.",
  "error.gateway.body_too_large": "This is too large for Vilicus. Try with less content.",
  "error.gateway.body_not_json": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_too_slow": "Your request took too long to arrive. Try again in a moment.",
  "error.gateway.core_unavailable": "Vilicus is starting, or it has stopped.",
  "error.gateway.outcome_unknown": "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.gateway.unexpected_reply": "A fault keeps Vilicus from answering. Tell the person who looks after the server: its journal has the details.",
  "error.core.stopping": "Vilicus is stopping or restarting.",
  "error.core.busy": "Vilicus is handling too many requests. Try again in a moment.",
  "error.core.no_answer": "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.core.unsendable": "A fault keeps Vilicus from answering. Tell the person who looks after the server: its journal has the details.",
  "error.core.unsupported": "This version of Vilicus cannot do this.",
  "error.core.storage_unavailable": "Vilicus cannot read its data. Tell the person who looks after the server: its journal has the details.",
  "error.core.not_recorded": "Vilicus did not do this, because it cannot write it in its audit log. Tell the person who looks after the server.",
  "error.instance.no_name": "Vilicus has no name yet, and passkeys need one. The person who installed it has to finish the setup.",
  "error.login.refused": "Vilicus does not accept this passkey. Try another one, or ask the person who administers Vilicus.",
  "error.passkey.changed": "This passkey has changed since it was registered, so Vilicus no longer accepts it. Sign in with another one and register this one again. If you have no other, ask the person who administers Vilicus.",
  "error.login.expired": "This took too long, or this attempt was already used. Sign in again.",
  "error.registration.expired": "This took too long, or this attempt was already used. Start again.",
  "error.registration.refused": "Vilicus cannot take this passkey. Try with another device.",
  "error.session.ended": "Your session is over. Sign in again.",
  "error.session.unproven": "Vilicus asks for your passkey again. Open Vilicus in another tab to show it, then come back and try again. What is on this page stays.",
  "error.request.unsigned": "This browser did not sign what it sent. Sign in again.",
  "error.request.refused": "Vilicus did not recognise this browser. Sign in again: that also ends the session it had, if somebody copied it.",
  "error.request.replayed": "This browser and Vilicus no longer agree on where your session was. This happens when the data of the browser comes from a backup. Sign in again.",
  "error.session.renewed": "Your session has changed since. Nothing was done. Try again.",
  "error.device.not_paired": "Vilicus does not know this browser. It has to be paired again.",
  "error.device.other_member": "This browser is paired with another member of the household. Sign in on your own device, or in a browser profile of your own.",
  "error.device.refused": "Vilicus did not recognise the key of this browser. It has to be paired again.",
  "error.step_up.unknown": "There is nothing left to confirm here. Start again from the action you wanted.",
  "error.step_up.altered": "What you confirmed is not what Vilicus was asked to do. Reload the page and start again.",
  "error.step_up.used": "This request was already confirmed or tried. Check whether it is done before you start again.",
  "error.step_up.expired": "This took too long. Start again.",
  "error.step_up.refused": "Vilicus does not accept this passkey for this request. Start again, with one of your own.",
  "error.step_up.failed": "You confirmed, but Vilicus could not do it. Nothing has changed.",
  "error.step_up.unrecorded": "Vilicus did it, but its audit log may not have it. Tell the person who looks after the server.",
  "error.step_up.in_doubt": "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.passphrase.too_long": "This passphrase is too long.",
  "error.passphrase.character": "This passphrase contains a character that is hard to type again. Remove it.",
  "error.passphrase.combining_marks": "One letter of this passphrase has too many accents. Remove some of them.",
  "error.passphrase.too_short": "This passphrase is too short. Let chance choose: five words drawn from a list, or 16 characters.",
  "error.passphrase.too_guessable": "This passphrase is too easy to guess. Let chance choose: five words drawn from a list, or 16 characters."
};

// src/text/fr.ts
var fr = {
  "name": "Vilicus",
  "page.title": "{page:text} - Vilicus",
  "page.loading": "Vilicus se charge. Si cette page ne change pas, recharge-la. Il faut JavaScript et un navigateur à jour.",
  "page.not_found": "Page introuvable",
  "not_found.explanation": "Il n’y a rien à cette adresse.",
  "not_found.home": "Aller à l’accueil",
  "instance.asking": "Un instant",
  "instance.asking.explanation": "En attente d’une réponse de Vilicus.",
  "instance.not_set_up": "La configuration n’est pas terminée",
  "instance.not_set_up.explanation": "Vilicus n’a pas encore d’administrateur. La personne qui l’a installé doit terminer la configuration.",
  "instance.unreachable": "Vilicus ne répond pas",
  "instance.unreachable.explanation": "Vérifie que cet appareil est connecté au réseau de la maison et que le serveur est allumé.",
  "instance.unavailable": "Vilicus n’est pas disponible",
  "instance.failed": "Un problème est survenu",
  "instance.asks_again": {
    by: "seconds",
    cases: {
      one: "Nouvel essai automatique après {seconds:number} seconde.",
      many: "Nouvel essai automatique après {seconds:number} de secondes.",
      other: "Nouvel essai automatique après {seconds:number} secondes."
    }
  },
  "session.signed_out": "Aucune session ouverte",
  "session.signed_out.explanation": "Connecte-toi avec ta clé d’accès pour Vilicus.",
  "session.signed_in": "Ta session est ouverte",
  "session.signed_in.explanation": "Cette version de Vilicus n’a encore rien d’autre à montrer.",
  "session.proof_every": {
    by: "minutes",
    cases: {
      one: "Vilicus te redemande ta clé d’accès toutes les {minutes:number} minute.",
      many: "Vilicus te redemande ta clé d’accès tous les {minutes:number} de minutes.",
      other: "Vilicus te redemande ta clé d’accès toutes les {minutes:number} minutes."
    }
  },
  "session.proof_every.hours": {
    by: "hours",
    cases: {
      one: "Vilicus te redemande ta clé d’accès toutes les {hours:number} heure.",
      many: "Vilicus te redemande ta clé d’accès toutes les {hours:number} d’heures.",
      other: "Vilicus te redemande ta clé d’accès toutes les {hours:number} heures."
    }
  },
  "session.unproven": "C’est toujours toi ?",
  "session.unproven.explanation": "Vilicus te redemande ta clé d’accès de temps en temps, pour que personne ne continue à ta place.",
  "session.lost": "Il faut te reconnecter",
  "device.not_paired": "Vilicus ne connaît pas ce navigateur",
  "device.not_paired.explanation": "Vilicus ne s’ouvre que dans un navigateur associé. Si tu en as associé un, utilise-le dans sa fenêtre habituelle, pas en navigation privée. Si ses données ont été effacées, il faut l’associer de nouveau. Cette version de Vilicus ne sait pas encore le faire.",
  "device.no_storage": "Ce navigateur ne garde rien pour Vilicus",
  "device.no_storage.explanation": "Vilicus doit garder une clé dans ce navigateur. Autorise ce site à enregistrer des données dans les réglages du navigateur, puis recharge la page.",
  "device.busy": "Vilicus attend un autre onglet",
  "device.busy.explanation": "Un autre onglet de Vilicus attend encore une réponse dans ce navigateur. Ferme les onglets dont tu n’as pas besoin, puis réessaie.",
  "device.too_old": "Ce navigateur est trop ancien pour Vilicus",
  "device.too_old.explanation": "Mets ce navigateur à jour, ou utilises-en un autre qui est associé à Vilicus.",
  "sign_in.failed": "La connexion n’a pas abouti",
  "passkey.asking": "Suis les indications de ton appareil.",
  "passkey.not_given": "Ton appareil n’a pas donné de clé d’accès. Tu as annulé, cela a pris trop de temps, ou il n’a pas de clé d’accès pour Vilicus.",
  "passkey.other_address": "Les clés d’accès ne fonctionnent pas à cette adresse. Utilise celle que t’a donnée la personne qui a installé Vilicus.",
  "passkey.none": "Ce navigateur ne gère pas les clés d’accès. Utilise un navigateur à jour.",
  "confirm.waiting": "Confirme avec ta clé d’accès",
  "confirm.waiting.explanation": "Rien n’est fait tant que tu n’as pas confirmé.",
  "confirm.unreadable": "Vilicus ne peut pas montrer cette action",
  "confirm.unreadable.explanation": "Cette page ne sait pas dire ce qu’il y a à confirmer, donc rien n’a été fait. Recharge la page et recommence.",
  "confirm.done": "C’est fait",
  "confirm.done.explanation": "Tu as confirmé, et Vilicus l’a fait.",
  "confirm.not_done": "Cela n’a pas été fait",
  "confirm.in_doubt": "Vérifie si c’est fait",
  "action.sign_in": "Se connecter avec une clé d’accès",
  "action.sign_out": "Se déconnecter",
  "action.prove": "Continuer avec une clé d’accès",
  "action.confirm": "Confirmer avec une clé d’accès",
  "action.show_again": "Afficher de nouveau",
  "action.next": "Afficher l’action suivante",
  "text.foreign": "{words:text}",
  "text.empty": "Ce texte est vide.",
  "content.asking": "En attente du contenu.",
  "content.frame": "Contenu venu de l’extérieur du foyer",
  "content.stranger": "Une personne extérieure au foyer a écrit ce qui est dans ce cadre. Rien de ce qu’il contient ne vient de Vilicus.",
  "content.frame_empty": "Si le cadre reste vide, affiche le contenu de nouveau.",
  "content.no_frame": "Vilicus ne peut pas montrer ce contenu : une partie du serveur ne fonctionne pas. La personne qui a installé Vilicus peut la démarrer.",
  "content.cut": "Une partie de ce contenu ne peut pas être montrée.",
  "content.links": "Où mènent les liens de ce contenu",
  "content.links.explanation": "Vilicus a fait cette liste. Les liens ne s’ouvrent pas ici. Pour en ouvrir un, lis son adresse, puis copie-la et colle-la en haut d’un nouvel onglet.",
  "content.links.missing": "Ce contenu a plus de liens que cette liste n’en montre.",
  "content.link.says": "Le contenu dit :",
  "content.link.words": "{words:text}",
  "content.link.no_text": "Un lien sans texte",
  "content.link.web": "Site web",
  "content.link.mail": "Adresse e-mail",
  "content.link.phone": "Numéro de téléphone",
  "content.link.script": "Pas un site web",
  "content.link.app": "Pour une autre application, pas un site web",
  "content.link.incomplete": "Adresse incomplète",
  "content.link.too_long": "Adresse trop longue pour être montrée",
  "content.link.runs": "N’utilise pas cette adresse : elle peut lancer un programme, ou quelque chose dans ton navigateur.",
  "content.link.user": "Ce qui est avant le @ ne dit pas où mène ce lien. Le vrai site est celui écrit au-dessus.",
  "content.link.long_name": "Regarde la fin de ce nom, en lettres foncées : elle seule dit à qui est ce site.",
  "content.link.lookalike": "Ce nom est écrit en code, car il contient des accents ou des lettres d’un autre alphabet. Il peut imiter un nom que tu connais.",
  "content.link.copy": "Copier l’adresse",
  "content.link.copied": "Adresse copiée",
  "content.link.not_copied": "L’adresse n’a pas été copiée. Sélectionne-la, puis copie-la toi-même.",
  "action.again": "Réessayer",
  "action.again.busy": "Nouvel essai en cours",
  "error.retryable": "Vilicus n’a pas pu te répondre. Réessaie dans un instant.",
  "error.not_retryable": "Vilicus a refusé cette demande. Ce n’est pas la peine de réessayer.",
  "error.unknown_outcome": "Vilicus ne sait pas si ta demande a abouti. Regarde d’abord si c’est fait : en recommençant, tu risques de le faire deux fois.",
  "error.gateway.bad_host": "Vilicus ne répond pas à cette adresse. Utilise celle que t’a donnée la personne qui l’a installé.",
  "error.gateway.other_host": "Vilicus ne répond pas à cette adresse. Utilise celle que t’a donnée la personne qui l’a installé.",
  "error.gateway.cross_site": "Vilicus n’accepte cette demande que depuis ses propres pages. Recharge la page.",
  "error.gateway.not_found": "Vilicus n’a pas trouvé ce qu’il fallait pour cette page. Recharge-la.",
  "error.gateway.method_not_allowed": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.query_refused": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.body_refused": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.body_invalid": "Vilicus n’a pas pu lire ce que cette page a envoyé. Copie ce que tu as écrit, puis recharge la page.",
  "error.gateway.body_too_large": "C’est trop volumineux pour Vilicus. Essaie avec moins de contenu.",
  "error.gateway.body_not_json": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.body_too_slow": "Ta demande a mis trop de temps à arriver. Réessaie dans un instant.",
  "error.gateway.core_unavailable": "Vilicus est en train de démarrer, ou il est arrêté.",
  "error.gateway.outcome_unknown": "Vilicus ne sait pas si ta demande a abouti. Regarde d’abord si c’est fait : en recommençant, tu risques de le faire deux fois.",
  "error.gateway.unexpected_reply": "Une erreur empêche Vilicus de répondre. Préviens la personne qui s’occupe du serveur : le journal en donne les détails.",
  "error.core.stopping": "Vilicus est en train de s’arrêter ou de redémarrer.",
  "error.core.busy": "Vilicus a trop de demandes en cours. Réessaie dans un instant.",
  "error.core.no_answer": "Vilicus ne sait pas si ta demande a abouti. Regarde d’abord si c’est fait : en recommençant, tu risques de le faire deux fois.",
  "error.core.unsendable": "Une erreur empêche Vilicus de répondre. Préviens la personne qui s’occupe du serveur : le journal en donne les détails.",
  "error.core.unsupported": "Cette version de Vilicus ne permet pas cette action.",
  "error.core.storage_unavailable": "Vilicus ne peut pas lire ses données. Préviens la personne qui s’occupe du serveur : le journal en donne les détails.",
  "error.core.not_recorded": "Vilicus ne l’a pas fait, car il ne peut pas l’écrire dans son journal d’audit. Préviens la personne qui s’occupe du serveur.",
  "error.instance.no_name": "Vilicus n’a pas encore de nom, et il en faut un pour les clés d’accès. La personne qui l’a installé doit terminer la configuration.",
  "error.login.refused": "Vilicus n’accepte pas cette clé d’accès. Essaies-en une autre, ou demande à la personne qui administre Vilicus.",
  "error.passkey.changed": "Cette clé d’accès a changé depuis son enregistrement, et Vilicus ne l’accepte plus. Connecte-toi avec une autre, puis enregistre celle-ci à nouveau. Si tu n’en as pas d’autre, demande à la personne qui administre Vilicus.",
  "error.login.expired": "Cela a pris trop de temps, ou cet essai a déjà servi. Connecte-toi à nouveau.",
  "error.registration.expired": "Cela a pris trop de temps, ou cet essai a déjà servi. Recommence.",
  "error.registration.refused": "Vilicus ne peut pas prendre cette clé d’accès. Essaie avec un autre appareil.",
  "error.session.ended": "Ta session est terminée. Connecte-toi à nouveau.",
  "error.session.unproven": "Vilicus te redemande ta clé d’accès. Ouvre Vilicus dans un autre onglet pour la donner, puis reviens et réessaie. Ce qui est sur cette page y reste.",
  "error.request.unsigned": "Ce navigateur n’a pas signé ce qu’il a envoyé. Reconnecte-toi.",
  "error.request.refused": "Vilicus n’a pas reconnu ce navigateur. Reconnecte-toi : cela met aussi fin à la session qu’il avait, si quelqu’un l’a copiée.",
  "error.request.replayed": "Ce navigateur et Vilicus ne savent plus où en était ta session. Cela arrive quand les données du navigateur viennent d’une sauvegarde. Reconnecte-toi.",
  "error.session.renewed": "Ta session a changé entre-temps. Rien n’a été fait. Réessaie.",
  "error.device.not_paired": "Vilicus ne connaît pas ce navigateur. Il faut l’associer de nouveau.",
  "error.device.other_member": "Ce navigateur est associé à une autre personne du foyer. Connecte-toi sur ton appareil, ou dans un profil de navigateur à toi.",
  "error.device.refused": "Vilicus n’a pas reconnu la clé de ce navigateur. Il faut l’associer de nouveau.",
  "error.step_up.unknown": "Il n’y a plus rien à confirmer ici. Repars de l’action que tu voulais faire.",
  "error.step_up.altered": "Ce que tu as confirmé n’est pas ce qui était demandé à Vilicus. Recharge la page et recommence.",
  "error.step_up.used": "Cette demande a déjà été confirmée ou tentée. Regarde si c’est fait avant de recommencer.",
  "error.step_up.expired": "Cela a pris trop de temps. Recommence.",
  "error.step_up.refused": "Vilicus n’accepte pas cette clé d’accès pour cette demande. Recommence avec une des tiennes.",
  "error.step_up.failed": "Tu as confirmé, mais Vilicus n’a pas pu le faire. Rien n’a changé.",
  "error.step_up.unrecorded": "Vilicus l’a fait, mais son journal d’audit ne l’a peut-être pas. Préviens la personne qui s’occupe du serveur.",
  "error.step_up.in_doubt": "Vilicus ne sait pas si ta demande a abouti. Regarde d’abord si c’est fait : en recommençant, tu risques de le faire deux fois.",
  "error.passphrase.too_long": "Ta phrase secrète est trop longue.",
  "error.passphrase.character": "Ta phrase secrète contient un caractère difficile à retaper. Retire-le.",
  "error.passphrase.combining_marks": "Une lettre de ta phrase secrète porte trop d’accents. Retires-en quelques-uns.",
  "error.passphrase.too_short": "Ta phrase secrète est trop courte. Laisse le hasard choisir : cinq mots tirés d’une liste, ou 16 caractères.",
  "error.passphrase.too_guessable": "Ta phrase secrète est trop facile à deviner. Laisse le hasard choisir : cinq mots tirés d’une liste, ou 16 caractères."
};

// src/text.ts
var catalogs = {
  en: byName(en),
  fr: byName(fr)
};
function text(key, ...given) {
  return textIn(language(), key, ...given);
}
function textIn(language2, key, ...given) {
  const message = catalogs[language2].get(key);
  const values = byName(given[0] ?? {});
  let form;
  if (typeof message === "string") {
    form = message;
  } else {
    const category = new Intl.PluralRules(language2).select(values.get(message.by));
    form = byName(message.cases).get(category);
  }
  return form.replaceAll(/\{(\w+):\w+\}/g, (_2, place) => written(language2, values.get(place)));
}
function byName(table) {
  return new Map(Object.entries(table));
}
function written(language2, value) {
  switch (typeof value) {
    case "string":
      return value;
    case "number":
      return new Intl.NumberFormat(language2).format(value);
    default:
      return new Intl.DateTimeFormat(language2, { dateStyle: "long", timeStyle: "short" }).format(value);
  }
}
function errorTextKey(error) {
  if (isErrorKey(error.message_key)) {
    return error.message_key;
  }
  switch (error.retry_class) {
    case "retryable":
      return "error.retryable";
    case "not_retryable":
      return "error.not_retryable";
    default:
      return "error.unknown_outcome";
  }
}
function isErrorKey(key) {
  return key.startsWith("error.") && Object.hasOwn(en, key);
}

// src/instance.ts
var asking = {
  title: "instance.asking",
  explanation: "instance.asking.explanation",
  again: "never"
};
var AGAIN_MS = 1e4;
var SILENCE_MS2 = 500;
function viewOf(outcome) {
  if (outcome.kind !== "answered") {
    return unavailable(outcome);
  }
  return outcome.answer.bootstrap_complete ? null : {
    title: "instance.not_set_up",
    explanation: "instance.not_set_up.explanation",
    again: "by_itself"
  };
}
function unavailable(outcome) {
  if (outcome.kind !== "refused") {
    return {
      title: "instance.unreachable",
      explanation: "instance.unreachable.explanation",
      again: "by_itself"
    };
  }
  const { retry_class } = outcome.error;
  const explanation = errorTextKey(outcome.error);
  switch (retry_class) {
    case "retryable":
      return { title: "instance.unavailable", explanation, again: "by_itself" };
    case "not_retryable":
      return { title: "instance.failed", explanation, again: "never" };
    default:
      return { title: "instance.failed", explanation: "error.retryable", again: "on_demand" };
  }
}

// src/pages.ts
var pages = { "/": "home" };
function pageAt(path) {
  return isPath(path) ? pages[path] : "not_found";
}
function isPath(path) {
  return Object.hasOwn(pages, path);
}

// src/passkey.ts
async function assertionFor(asked, options = {}) {
  if (typeof PublicKeyCredential === "undefined") {
    return { kind: "no_passkeys" };
  }
  try {
    const credential = await navigator.credentials.get({
      ...options,
      publicKey: {
        challenge: bytesFromBase64Url(asked.challenge),
        rpId: asked.rp_id,
        timeout: asked.timeout_seconds * 1e3,
        userVerification: "required"
      }
    });
    if (!(credential instanceof PublicKeyCredential) || !(credential.response instanceof AuthenticatorAssertionResponse) || credential.response.userHandle === null) {
      return { kind: "not_given" };
    }
    const { clientDataJSON, authenticatorData, signature, userHandle } = credential.response;
    const text2 = (bytes) => base64UrlFromBytes(new Uint8Array(bytes));
    return {
      kind: "given",
      assertion: {
        credential_id: text2(credential.rawId),
        client_data: text2(clientDataJSON),
        authenticator_data: text2(authenticatorData),
        signature: text2(signature),
        user_handle: text2(userHandle)
      }
    };
  } catch (error) {
    const isOfAddress = error instanceof DOMException && error.name === "SecurityError";
    return { kind: isOfAddress ? "other_address" : "not_given" };
  }
}
async function signIn() {
  const device = await ownDevice();
  if (device.kind === "unsigned") {
    return device;
  }
  const begun = await read(routes.loginChallenge, isLoginChallenge);
  if (begun.kind !== "answered") {
    return begun;
  }
  const given = await assertionFor(begun.answer);
  if (given.kind !== "given") {
    return given;
  }
  const nonce = await read(routes.deviceNonce, isDeviceNonce, device.id);
  if (nonce.kind !== "answered") {
    return nonce;
  }
  const { token } = begun.answer;
  try {
    const login = { token, assertion: given.assertion, device: await proofFor(nonce.answer) };
    const opened2 = await openSession(
      () => change(routes.login, login, isLoggedIn),
      (outcome) => outcome.kind === "answered" ? outcome.answer.session : null
    );
    return opened2.kind === "answered" ? { ...opened2, answer: opened2.answer.state } : opened2;
  } catch {
    return { kind: "unsigned", why: "no_storage" };
  }
}
async function proveSession() {
  const begun = await read(routes.proofChallenge, isLoginChallenge);
  if (begun.kind !== "answered") {
    return begun;
  }
  const given = await assertionFor(begun.answer);
  if (given.kind !== "given") {
    return given;
  }
  const proof = { token: begun.answer.token, assertion: given.assertion };
  const proven = await change(routes.prove, proof, isSessionState);
  return proven.kind === "no_answer" ? read(routes.session, isSessionState) : proven;
}

// src/session.ts
var signedOut = {
  title: "session.signed_out",
  explanation: "session.signed_out.explanation",
  again: "when_seen",
  offer: "sign_in"
};
var signedIn = ({ proof_minutes }) => ({
  title: "session.signed_in",
  explanation: "session.signed_in.explanation",
  again: "when_seen",
  offer: "sign_out",
  proofMinutes: proof_minutes
});
var unproven = {
  title: "session.unproven",
  explanation: "session.unproven.explanation",
  again: "when_seen",
  offer: "prove"
};
function unsignedView({ why }) {
  switch (why) {
    case "not_paired":
      return { title: "device.not_paired", explanation: "device.not_paired.explanation", again: "when_seen" };
    case "no_storage":
      return { title: "device.no_storage", explanation: "device.no_storage.explanation", again: "when_seen" };
    case "no_session":
      return signedOut;
    case "busy":
      return { title: "device.busy", explanation: "device.busy.explanation", again: "on_demand" };
    case "too_old":
      return { title: "device.too_old", explanation: "device.too_old.explanation", again: "never" };
  }
}
var LOST = ["request.unsigned", "request.refused", "request.replayed", "session.renewed"];
function sessionView(outcome) {
  switch (outcome.kind) {
    case "answered":
      return signedIn(outcome.answer);
    case "unsigned":
      return unsignedView(outcome);
    case "no_answer":
      return unavailable(outcome);
    case "refused": {
      const { code } = outcome.error;
      if (code === "session.ended") {
        return signedOut;
      }
      if (code === "session.unproven") {
        return unproven;
      }
      return LOST.includes(code) ? { title: "session.lost", explanation: errorTextKey(outcome.error), again: "when_seen", offer: "sign_in" } : unavailable(outcome);
    }
  }
}
function signInView(outcome) {
  const failed = { title: "sign_in.failed", again: "never" };
  switch (outcome.kind) {
    case "answered":
      return signedIn(outcome.answer);
    case "refused":
      switch (outcome.error.code) {
        // The Core removed this device, or knows another key of it. A second try would change nothing.
        case "device.not_paired":
          return unsignedView({ kind: "unsigned", why: "not_paired" });
        case "device.refused":
          return { title: "device.not_paired", explanation: "error.device.refused", again: "when_seen" };
        default:
          return { ...failed, explanation: errorTextKey(outcome.error), offer: "sign_in" };
      }
    case "not_given":
      return { ...failed, explanation: "passkey.not_given", offer: "sign_in" };
    case "other_address":
      return { ...failed, explanation: "passkey.other_address" };
    case "no_passkeys":
      return { ...failed, explanation: "passkey.none" };
    case "unsigned":
      return unsignedView(outcome);
    case "no_answer":
      return unavailable(outcome);
  }
}
function proofView(outcome) {
  switch (outcome.kind) {
    case "not_given":
      return { ...unproven, explanation: "passkey.not_given" };
    case "other_address":
      return { ...unproven, explanation: "passkey.other_address" };
    case "no_passkeys":
      return { ...unproven, explanation: "passkey.none" };
    case "refused":
      return outcome.error.code.startsWith("login.") || outcome.error.code === "passkey.changed" ? { ...unproven, explanation: errorTextKey(outcome.error) } : sessionView(outcome);
    default:
      return sessionView(outcome);
  }
}

// src/shell.ts
var OFFERS = { sign_in: "action.sign_in", sign_out: "action.sign_out", prove: "action.prove" };
var Shell = class extends Component {
  static properties = {
    page: { state: true },
    instance: { state: true },
    isTrying: { state: true },
    isSigning: { state: true },
    isSilent: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: flex;
        flex-direction: column;
        min-height: 100dvh;
      }
      header {
        border-top: 0.25rem solid var(--accent);
        border-bottom: 1px solid var(--line);
        background: var(--surface);
      }
      header a {
        display: inline-flex;
        align-items: center;
        gap: 0.75rem;
        min-height: 3.5rem;
        margin-inline: var(--margin);
        color: var(--ink);
        font-size: 1.25rem;
        font-weight: 600;
        text-decoration: none;
      }
      img {
        display: block;
        width: 2rem;
        height: 2rem;
      }
      main {
        flex: 1;
        box-sizing: border-box;
        width: 100%;
        max-width: 38rem;
        margin-inline: auto;
        padding: clamp(2rem, 12vh, 7rem) var(--margin) 3rem;
      }
      a {
        overflow-wrap: anywhere;
      }
      main a {
        color: var(--accent-text);
      }
      a:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
      }
    `
  ];
  /** How often the member began to sign in or out, or to show who they are. */
  signings = 0;
  isAsking = false;
  next;
  stopListening;
  gone = new AbortController();
  constructor() {
    super();
    this.page = pageAt(location.pathname);
    this.instance = asking;
    this.isTrying = false;
    this.isSigning = false;
    this.isSilent = this.page === "home" && performance.now() <= SILENCE_MS2;
  }
  connectedCallback() {
    super.connectedCallback();
    addEventListener("popstate", this.arrive);
    addEventListener("online", this.wakeByItself);
    addEventListener("visibilitychange", this.wake);
    this.gone = new AbortController();
    this.stopListening = whenChanged(this.lookAgain);
    this.wake();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    removeEventListener("popstate", this.arrive);
    removeEventListener("online", this.wakeByItself);
    removeEventListener("visibilitychange", this.wake);
    clearTimeout(this.next);
    this.stopListening?.();
    this.gone.abort();
    followChanges(false);
  }
  /**
   * Whichever answer says who the member is calls this, once it has set the language. That of the instance does as long
   * as no other is waited for.
   */
  endSilence = () => {
    this.isSilent = false;
  };
  wake = () => {
    this.look(false);
  };
  /** The same, without the member: it does not make their session last. */
  wakeByItself = () => {
    this.look(true);
  };
  /** Asks for the state of the instance if somebody looks at it, and it is not known or may be over. */
  look(isByItself) {
    const { again } = this.instance;
    const isOpen = this.instance === asking || again === "by_itself" || again === "when_seen";
    if (isOpen && !this.isSigning && this.page === "home" && !document.hidden) {
      void this.ask(isByItself);
    }
  }
  async ask(isByItself) {
    if (this.isAsking) {
      return;
    }
    clearTimeout(this.next);
    this.isAsking = true;
    if (this.isSilent) {
      setTimeout(this.endSilence, SILENCE_MS2);
    }
    const { signings } = this;
    const view = viewOf(await read(routes.instance, isInstanceState)) ?? sessionView(await (isByItself ? this.readSessionAgain() : read(routes.session, isSessionState)));
    if (signings === this.signings) {
      this.instance = view;
    }
    this.endSilence();
    this.isAsking = false;
    if (this.instance.again === "by_itself" && this.isConnected) {
      this.next = setTimeout(this.wakeByItself, AGAIN_MS);
    }
    if (this.isTrying) {
      this.isTrying = false;
      await this.updateComplete;
      if (!this.shadowRoot?.activeElement) {
        this.focusTitle();
      }
    }
  }
  /**
   * The session may have ended, in another tab for example. When nothing says so, the page stays as it is: a Gateway
   * that is away for a moment takes nothing from the screen.
   */
  lookAgain = async ({ everything }) => {
    if (!everything || this.isSigning) {
      return;
    }
    const { signings } = this;
    const view = sessionView(await this.readSessionAgain());
    if (signings === this.signings && view.again === "when_seen") {
      this.instance = view;
    }
  };
  readSessionAgain() {
    return readAgain(this.gone.signal, routes.session, isSessionState);
  }
  tryAgain = () => {
    this.isTrying = true;
    void this.ask(false);
  };
  /** Signs in or out, or proves who is there, and shows what came of it, from its title. */
  async runSigning(act) {
    if (this.isSigning) {
      return;
    }
    clearTimeout(this.next);
    this.signings += 1;
    this.isSigning = true;
    this.instance = await act();
    this.isSigning = false;
    if (this.instance.again === "by_itself" && this.isConnected) {
      this.next = setTimeout(this.wakeByItself, AGAIN_MS);
    }
    await this.updateComplete;
    this.focusTitle();
  }
  signIn = () => this.runSigning(async () => signInView(await signIn()));
  prove = () => this.runSigning(async () => proofView(await proveSession()));
  signOut = () => this.runSigning(async () => {
    const ended = await change(routes.logout, { kind: "this_session" }, isLogoutScope);
    return ended.kind === "answered" ? signedOut : sessionView(ended);
  });
  runOffer = () => {
    switch (this.instance.offer) {
      case "sign_out":
        return this.signOut();
      case "prove":
        return this.prove();
      default:
        return this.signIn();
    }
  };
  /** Shows the page of the address. As after a load, a reader starts at its title, not where the link was. */
  arrive = async () => {
    this.page = pageAt(location.pathname);
    this.endSilence();
    this.wake();
    await this.updateComplete;
    this.focusTitle();
  };
  focusTitle() {
    this.renderRoot.querySelector("h1")?.focus();
  }
  /** Follows a link to a page of the client without loading the document again. */
  follow = (click) => {
    const link = click.composedPath().find((target) => target instanceof HTMLAnchorElement);
    const isPlain = click.button === 0 && !click.ctrlKey && !click.metaKey && !click.shiftKey && !click.altKey;
    if (!link || link.origin !== location.origin || link.target !== "" || !isPlain) {
      return;
    }
    click.preventDefault();
    if (link.href !== location.href) {
      history.pushState(null, "", link.href);
    }
    void this.arrive();
  };
  updated() {
    followChanges(this.isConnected && this.instance.offer === "sign_out");
    const title = this.page === "home" ? this.instance.title : "page.not_found";
    document.title = this.isSilent ? text("name") : text("page.title", { page: text(title) });
  }
  render() {
    return b2`
      <header>
        <a href="/" @click=${this.follow}>
          <picture>
            <source media="(prefers-color-scheme: dark)" srcset=${logo_dark_default} />
            <img src=${logo_default} alt="" width="32" height="32" />
          </picture>
          ${text("name")}
        </a>
      </header>
      <main>${this.page === "home" ? this.home() : this.notFound()}</main>
    `;
  }
  home() {
    if (this.isSilent) {
      return b2`<div role="status"></div>`;
    }
    const { title, explanation, again, offer, proofMinutes } = this.instance;
    return b2`
      <div role="status">
        <h1 tabindex="-1">${text(title)}</h1>
        <p>${text(explanation)}</p>
        ${proofMinutes === void 0 ? A : b2`<p class="quiet">${proofMinutes % 60 === 0 ? text("session.proof_every.hours", { hours: proofMinutes / 60 }) : text("session.proof_every", { minutes: proofMinutes })}</p>`}
        ${this.isSigning || this.isTrying || again === "by_itself" ? this.following() : A}
      </div>
      ${offer ? b2`<button type="button" @click=${this.runOffer}>${text(OFFERS[offer])}</button>` : A}
      ${again === "never" || again === "when_seen" ? A : b2`<button type="button" @click=${this.tryAgain}>
            ${text("action.again")}
          </button>`}
    `;
  }
  /** What the page waits for, or does next without the member. */
  following() {
    if (this.isSigning) {
      return b2`<p class="quiet">${text("passkey.asking")}</p>`;
    }
    return b2`<p class="quiet">
      ${this.isTrying ? text("action.again.busy") : text("instance.asks_again", { seconds: AGAIN_MS / 1e3 })}
    </p>`;
  }
  notFound() {
    return b2`
      <h1 tabindex="-1">${text("page.not_found")}</h1>
      <p>${text("not_found.explanation")}</p>
      <p><a href="/" @click=${this.follow}>${text("not_found.home")}</a></p>
    `;
  }
};
customElements.define("vilicus-shell", Shell);
