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
  instance: { method: "GET", path: "/api/v1/instance", takesId: false, changesState: false },
  /** Where the links of external content lead, which a client shows beside the frame of the content. */
  external_links: { method: "GET", path: "/api/v1/external-content", takesId: true, changesState: false }
};

// src/api/request.ts
var ANSWER_MS = 3e4;
async function read(route, isAnswer, ...id) {
  try {
    const response = await fetch([route.path, ...id].join("/"), {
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
function isApiError(value) {
  return hasFields(value) && typeof value["code"] === "string" && typeof value["message_key"] === "string" && typeof value["retry_class"] === "string";
}
function hasFields(value) {
  return typeof value === "object" && value !== null;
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
  "instance.signed_out": "You are not signed in",
  "instance.signed_out.explanation": "Vilicus is running. Signing in is not possible in this version yet.",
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
  "content.asking": "Waiting for the content.",
  "content.frame": "Content from outside the household",
  "content.stranger": "Somebody outside the household wrote what is in this box. Nothing in it comes from Vilicus.",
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
  "error.gateway.not_found": "Vilicus did not find what this page needs. Reload it.",
  "error.gateway.method_not_allowed": "Vilicus refused this request. Reload the page.",
  "error.gateway.query_refused": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_refused": "Vilicus refused this request. Reload the page.",
  "error.gateway.body_invalid": "Vilicus could not read what this page sent. Copy what you typed, then reload the page.",
  "error.gateway.body_too_large": "This is too large for Vilicus. Try with less content.",
  "error.gateway.core_unavailable": "Vilicus is starting, or it has stopped.",
  "error.gateway.outcome_unknown": "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.gateway.unexpected_reply": "A fault keeps Vilicus from answering. Tell the person who looks after the server: its journal has the details.",
  "error.core.stopping": "Vilicus is stopping or restarting.",
  "error.core.busy": "Vilicus is handling too many requests. Try again in a moment.",
  "error.core.no_answer": "Vilicus cannot tell whether your request went through. Check first whether it is done: trying again could do it twice.",
  "error.core.unsendable": "A fault keeps Vilicus from answering. Tell the person who looks after the server: its journal has the details.",
  "error.core.unsupported": "This version of Vilicus cannot do this.",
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
  "instance.signed_out": "Aucune session ouverte",
  "instance.signed_out.explanation": "Vilicus fonctionne, mais tu ne peux pas encore te connecter avec cette version.",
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
  "content.asking": "En attente du contenu.",
  "content.frame": "Contenu venu de l’extérieur du foyer",
  "content.stranger": "Une personne extérieure au foyer a écrit ce qui est dans ce cadre. Rien de ce qu’il contient ne vient de Vilicus.",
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
  "error.gateway.not_found": "Vilicus n’a pas trouvé ce qu’il fallait pour cette page. Recharge-la.",
  "error.gateway.method_not_allowed": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.query_refused": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.body_refused": "Vilicus a refusé cette demande. Recharge la page.",
  "error.gateway.body_invalid": "Vilicus n’a pas pu lire ce que cette page a envoyé. Copie ce que tu as écrit, puis recharge la page.",
  "error.gateway.body_too_large": "C’est trop volumineux pour Vilicus. Essaie avec moins de contenu.",
  "error.gateway.core_unavailable": "Vilicus est en train de démarrer, ou il est arrêté.",
  "error.gateway.outcome_unknown": "Vilicus ne sait pas si ta demande a abouti. Regarde d’abord si c’est fait : en recommençant, tu risques de le faire deux fois.",
  "error.gateway.unexpected_reply": "Une erreur empêche Vilicus de répondre. Préviens la personne qui s’occupe du serveur : le journal en donne les détails.",
  "error.core.stopping": "Vilicus est en train de s’arrêter ou de redémarrer.",
  "error.core.busy": "Vilicus a trop de demandes en cours. Réessaie dans un instant.",
  "error.core.no_answer": "Vilicus ne sait pas si ta demande a abouti. Regarde d’abord si c’est fait : en recommençant, tu risques de le faire deux fois.",
  "error.core.unsendable": "Une erreur empêche Vilicus de répondre. Préviens la personne qui s’occupe du serveur : le journal en donne les détails.",
  "error.core.unsupported": "Cette version de Vilicus ne permet pas cette action.",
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
var SILENCE_MS = 500;
function viewOf(outcome) {
  switch (outcome.kind) {
    case "answered":
      return outcome.answer.bootstrap_complete ? {
        title: "instance.signed_out",
        explanation: "instance.signed_out.explanation",
        again: "never"
      } : {
        title: "instance.not_set_up",
        explanation: "instance.not_set_up.explanation",
        again: "by_itself"
      };
    case "refused": {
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
    case "no_answer":
      return {
        title: "instance.unreachable",
        explanation: "instance.unreachable.explanation",
        again: "by_itself"
      };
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

// src/shell.ts
var Shell = class extends Component {
  static properties = {
    page: { state: true },
    instance: { state: true },
    isTrying: { state: true },
    isSilent: { state: true }
  };
  static styles = i`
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
    /* A word may be longer than a small screen with large letters is wide. Not every browser hyphenates one that
       begins with a capital, so titles and buttons are sized to hold theirs. */
    h1,
    p,
    a,
    button {
      overflow-wrap: anywhere;
    }
    p {
      hyphens: auto;
    }
    h1 {
      margin: 0 0 0.75rem;
      font-size: min(14vw, clamp(1.625rem, 1.3rem + 1.6vw, 2.25rem));
      line-height: 1.2;
      text-wrap: balance;
    }
    p {
      margin: 0 0 0.75rem;
    }
    .quiet {
      color: var(--quiet);
    }
    main a {
      color: var(--accent-text);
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
    a:focus-visible,
    button:focus-visible {
      outline: 0.1875rem solid var(--focus);
      outline-offset: 0.1875rem;
    }
  `;
  isAsking = false;
  next;
  constructor() {
    super();
    this.page = pageAt(location.pathname);
    this.instance = asking;
    this.isTrying = false;
    this.isSilent = this.page === "home" && performance.now() <= SILENCE_MS;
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
  /**
   * Whichever answer says who the member is calls this, once it has set the language. That of the instance does as long
   * as no other is waited for.
   */
  endSilence = () => {
    this.isSilent = false;
  };
  /** Asks for the state of the instance if somebody looks at it, and it is not known or may be over. */
  wake = () => {
    const isOpen = this.instance === asking || this.instance.again === "by_itself";
    if (isOpen && this.page === "home" && !document.hidden) {
      void this.ask();
    }
  };
  async ask() {
    if (this.isAsking) {
      return;
    }
    clearTimeout(this.next);
    this.isAsking = true;
    if (this.isSilent) {
      setTimeout(this.endSilence, SILENCE_MS);
    }
    this.instance = viewOf(await read(routes.instance, isInstanceState));
    this.endSilence();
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
    const { title, explanation, again } = this.instance;
    return b2`
      <div role="status">
        <h1 tabindex="-1">${text(title)}</h1>
        <p>${text(explanation)}</p>
        ${this.isTrying || again === "by_itself" ? this.following() : A}
      </div>
      ${again === "never" ? A : b2`<button type="button" @click=${this.tryAgain}>
            ${text("action.again")}
          </button>`}
    `;
  }
  /** What happens next without the member. */
  following() {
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
