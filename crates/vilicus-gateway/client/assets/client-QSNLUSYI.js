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
  instance: { method: "GET", path: "/api/v1/instance", changesState: false },
  /** Begins a login. The server keeps nothing of it. */
  loginChallenge: { method: "POST", path: "/api/v1/login/challenge", changesState: false },
  /** Logs a member in. The session is in a cookie no script reads. */
  login: { method: "POST", path: "/api/v1/login", changesState: true },
  /** Who is logged in. It does not make the session last longer. */
  session: { method: "GET", path: "/api/v1/session", changesState: false },
  /** Logs out. */
  logout: { method: "POST", path: "/api/v1/logout", changesState: true },
  /** Confirms a request that waits for it, which the server then executes. */
  stepUp: { method: "POST", path: "/api/v1/step-up", changesState: true }
};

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

// src/api/request.ts
var ANSWER_MS = 3e4;
function read(route, isAnswer) {
  return ask(route, {}, isAnswer);
}
function change(route, body, isAnswer) {
  const call = { call_id: newCallId(), body };
  const headers = { "content-type": "application/json" };
  return ask(route, { headers, body: JSON.stringify(call) }, isAnswer);
}
async function ask(route, sent, isAnswer) {
  try {
    const response = await fetch(route.path, {
      ...sent,
      method: route.method,
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(ANSWER_MS)
    });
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
  return hasFields(value) && typeof value["member"] === "string";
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

// src/controls.ts
var controls = i`
  h1 {
    margin: 0 0 0.75rem;
    font-size: clamp(1.625rem, 1.3rem + 1.6vw, 2.25rem);
    line-height: 1.2;
    text-wrap: balance;
  }
  p {
    margin: 0 0 0.75rem;
    overflow-wrap: break-word;
  }
  .quiet {
    color: var(--quiet);
  }
  button {
    min-height: 2.75rem;
    margin-top: 0.75rem;
    padding: 0.5rem 1.25rem;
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

// src/text.ts
var texts = {
  "name": "Vilicus",
  "page.loading": "Vilicus is loading. If nothing else appears, load the page again. It needs JavaScript and a current browser.",
  "page.home": "Home",
  "page.not_found": "Page not found",
  "not_found.explanation": "Nothing is at this address.",
  "not_found.home": "Go to the home page",
  "instance.asking": "Connecting",
  "instance.asking.explanation": "Waiting for an answer from Vilicus.",
  "instance.not_set_up": "Not set up yet",
  "instance.not_set_up.explanation": "This Vilicus has no administrator yet. The person who installed it finishes the setup.",
  "session.signed_out": "You are not signed in",
  "session.signed_out.explanation": "Sign in with the passkey you have for Vilicus.",
  "session.signed_in": "You are signed in",
  "session.signed_in.explanation": "This version has nothing more to show yet.",
  "sign_in.failed": "You are not signed in",
  "passkey.asking": "Waiting for your device.",
  "passkey.not_given": "Your device gave no passkey: it was cancelled, it took too long, or this device has none for Vilicus.",
  "passkey.other_address": "Passkeys work only at the name of this Vilicus. Open it by its name.",
  "passkey.none": "This browser has no passkeys. Use a current one.",
  "confirm.waiting": "Confirm with your passkey",
  "confirm.waiting.explanation": "Nothing is done before you confirm it.",
  "confirm.done": "Done",
  "confirm.done.explanation": "You confirmed it, and it is done.",
  "confirm.not_done": "This was not done",
  "confirm.in_doubt": "It is not known whether this was done",
  "action.sign_in": "Sign in with a passkey",
  "action.sign_out": "Sign out",
  "action.confirm": "Confirm with a passkey",
  "instance.unreachable": "No answer from Vilicus",
  "instance.unreachable.explanation": "Check that this device is on the household network, and that the server is on.",
  "instance.unavailable": "Vilicus is not available",
  "instance.failed": "Something went wrong",
  "instance.asks_again": "This page tries again by itself.",
  "action.again": "Try again",
  "action.again.busy": "Trying",
  "error.retryable": "Vilicus could not do this now. Try again in a moment.",
  "error.not_retryable": "Vilicus refused this. Trying again will not help.",
  "error.unknown_outcome": "It is not known whether this was done. Check before you try again.",
  "error.gateway.bad_host": "The address of this page is not one Vilicus accepts.",
  "error.gateway.other_host": "The address of this page is not the name of this Vilicus. Open it by its name.",
  "error.gateway.cross_site": "Vilicus takes this only from its own page. Load the page again.",
  "error.gateway.body_not_json": "Vilicus does not take this request. Load the page again.",
  "error.gateway.body_too_slow": "The connection is too slow. Try again in a moment.",
  "error.gateway.not_found": "Vilicus does not have what this page asked for. Load the page again.",
  "error.gateway.method_not_allowed": "Vilicus does not take this request. Load the page again.",
  "error.gateway.query_refused": "Vilicus does not take this request. Load the page again.",
  "error.gateway.body_refused": "Vilicus does not take this request. Load the page again.",
  "error.gateway.body_invalid": "Vilicus could not read what this page sent. Load the page again.",
  "error.gateway.body_too_large": "This is too large for Vilicus.",
  "error.gateway.core_unavailable": "It is starting, or it has stopped.",
  "error.gateway.outcome_unknown": "It is not known whether this was done. Check before you try again.",
  "error.gateway.unexpected_reply": "Vilicus has a fault. Its operator finds more in the journal of the server.",
  "error.core.stopping": "It is stopping, or starting again.",
  "error.core.busy": "It has too much to do. Try again in a moment.",
  "error.core.no_answer": "It is not known whether this was done. Check before you try again.",
  "error.core.unsendable": "Vilicus has an answer it cannot send. Its operator finds more in the journal of the server.",
  "error.core.unsupported": "This version of Vilicus cannot do this.",
  "error.core.storage_unavailable": "It cannot read its data now. Its operator finds more in the journal of the server.",
  "error.core.not_recorded": "It cannot record this in its audit log now, so it did not do it.",
  "error.instance.no_name": "This Vilicus has no name yet, and passkeys need one. The person who installed it finishes the setup.",
  "error.login.refused": "Vilicus does not accept this passkey. Try another one, or ask an administrator of the household.",
  "error.passkey.changed": "This passkey has changed since it was registered, so Vilicus does not accept it any more. Sign in with another one and register this one again, or ask an administrator of the household.",
  "error.login.expired": "This took too long, or was used already. Sign in again.",
  "error.registration.expired": "This took too long, or was used already. Begin again.",
  "error.registration.refused": "Vilicus cannot take this passkey. Try another device.",
  "error.session.ended": "You are signed out. Sign in again.",
  "error.step_up.unknown": "Vilicus has nothing to confirm here any more. Begin again.",
  "error.step_up.altered": "What was confirmed is not what Vilicus was asked. Load the page again.",
  "error.step_up.used": "This was confirmed or tried already. Begin again.",
  "error.step_up.expired": "This took too long. Begin again.",
  "error.step_up.refused": "Vilicus does not accept this passkey here. Begin again with one of yours.",
  "error.step_up.failed": "You confirmed it, and Vilicus could not do it. Nothing changed.",
  "error.step_up.unrecorded": "It was done, but it may be missing in the audit log. Tell an administrator of the household.",
  "error.step_up.in_doubt": "It is not known whether this was done. Check before you try again."
};
function text(key) {
  return texts[key];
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
  return key.startsWith("error.") && Object.hasOwn(texts, key);
}

// src/instance.ts
var asking = {
  title: "instance.asking",
  explanation: "instance.asking.explanation",
  again: "never"
};
var AGAIN_MS = 1e4;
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
  if (outcome.kind === "no_answer") {
    return {
      title: "instance.unreachable",
      explanation: "instance.unreachable.explanation",
      again: "by_itself"
    };
  }
  const { retry_class } = outcome.error;
  const explanation = errorTextKey(outcome.error);
  if (retry_class === "retryable") {
    return { title: "instance.unavailable", explanation, again: "by_itself" };
  }
  const again = retry_class === "not_retryable" ? "never" : "on_demand";
  return { title: "instance.failed", explanation, again };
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
async function assertionFor(asked) {
  if (typeof PublicKeyCredential === "undefined") {
    return { kind: "no_passkeys" };
  }
  try {
    const credential = await navigator.credentials.get({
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
  const begun = await read(routes.loginChallenge, isLoginChallenge);
  if (begun.kind !== "answered") {
    return begun;
  }
  const given = await assertionFor(begun.answer);
  if (given.kind !== "given") {
    return given;
  }
  const { token } = begun.answer;
  return change(routes.login, { token, assertion: given.assertion }, isSessionState);
}

// src/session.ts
var signedOut = {
  title: "session.signed_out",
  explanation: "session.signed_out.explanation",
  again: "when_seen",
  offer: "sign_in"
};
var signedIn = {
  title: "session.signed_in",
  explanation: "session.signed_in.explanation",
  again: "when_seen",
  offer: "sign_out"
};
function sessionView(outcome) {
  if (outcome.kind === "answered") {
    return signedIn;
  }
  const isOver = outcome.kind === "refused" && outcome.error.code === "session.ended";
  return isOver ? signedOut : unavailable(outcome);
}
function signInView(outcome) {
  const failed = { title: "sign_in.failed", again: "never" };
  switch (outcome.kind) {
    case "answered":
      return signedIn;
    case "refused":
      return { ...failed, explanation: errorTextKey(outcome.error), offer: "sign_in" };
    case "not_given":
      return { ...failed, explanation: "passkey.not_given", offer: "sign_in" };
    case "other_address":
      return { ...failed, explanation: "passkey.other_address" };
    case "no_passkeys":
      return { ...failed, explanation: "passkey.none" };
    case "no_answer":
      return unavailable(outcome);
  }
}

// src/shell.ts
var Shell = class extends i4 {
  static properties = {
    page: { state: true },
    instance: { state: true },
    isTrying: { state: true },
    isSigning: { state: true }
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
      main a {
        color: var(--accent-text);
      }
      a:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
      }
    `
  ];
  /** How often the member began to sign in or out. */
  signings = 0;
  isAsking = false;
  next;
  constructor() {
    super();
    this.page = pageAt(location.pathname);
    this.instance = asking;
    this.isTrying = false;
    this.isSigning = false;
  }
  connectedCallback() {
    super.connectedCallback();
    addEventListener("popstate", this.arrive);
    addEventListener("online", this.wake);
    addEventListener("visibilitychange", this.wake);
    this.wake();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    removeEventListener("popstate", this.arrive);
    removeEventListener("online", this.wake);
    removeEventListener("visibilitychange", this.wake);
    clearTimeout(this.next);
  }
  /** Asks for the state of the instance if somebody looks at it, and it is not known or may be over. */
  wake = () => {
    const { again } = this.instance;
    const isOpen = this.instance === asking || again === "by_itself" || again === "when_seen";
    if (isOpen && !this.isSigning && this.page === "home" && !document.hidden) {
      void this.ask();
    }
  };
  async ask() {
    if (this.isAsking) {
      return;
    }
    clearTimeout(this.next);
    this.isAsking = true;
    const { signings } = this;
    const view = viewOf(await read(routes.instance, isInstanceState)) ?? sessionView(await read(routes.session, isSessionState));
    if (signings === this.signings) {
      this.instance = view;
    }
    this.isAsking = false;
    if (this.instance.again === "by_itself" && this.isConnected) {
      this.next = setTimeout(this.wake, AGAIN_MS);
    }
    if (this.isTrying) {
      this.isTrying = false;
      await this.updateComplete;
      if (!this.shadowRoot?.activeElement) {
        this.focusTitle();
      }
    }
  }
  tryAgain = () => {
    this.isTrying = true;
    void this.ask();
  };
  /** Signs in or out, and shows what came of it, from its title. */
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
      this.next = setTimeout(this.wake, AGAIN_MS);
    }
    await this.updateComplete;
    this.focusTitle();
  }
  signIn = () => this.runSigning(async () => signInView(await signIn()));
  signOut = () => this.runSigning(async () => {
    const ended = await change(routes.logout, { kind: "this_session" }, isLogoutScope);
    return ended.kind === "answered" ? signedOut : sessionView(ended);
  });
  /** Shows the page of the address. As after a load, a reader starts at its title, not where the link was. */
  arrive = async () => {
    this.page = pageAt(location.pathname);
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
    const title = this.page === "home" ? this.instance.title : "page.not_found";
    document.title = `${text(title)} - ${text("name")}`;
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
  /** What the page waits for, if the member began it. */
  busy() {
    if (this.isSigning) {
      return "passkey.asking";
    }
    return this.isTrying ? "action.again.busy" : null;
  }
  home() {
    const { title, explanation, again, offer } = this.instance;
    const next = this.busy() ?? (again === "by_itself" ? "instance.asks_again" : null);
    return b2`
      <div role="status">
        <h1 tabindex="-1">${text(title)}</h1>
        <p>${text(explanation)}</p>
        ${next === null ? A : b2`<p class="quiet">${text(next)}</p>`}
      </div>
      ${offer ? b2`<button type="button" @click=${offer === "sign_in" ? this.signIn : this.signOut}>
            ${text(offer === "sign_in" ? "action.sign_in" : "action.sign_out")}
          </button>` : A}
      ${again === "never" || again === "when_seen" ? A : b2`<button type="button" @click=${this.tryAgain}>
            ${text("action.again")}
          </button>`}
    `;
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
