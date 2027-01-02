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
  /** How far the setup of the instance is. It is there until the instance has its first administrator. */
  setup: { method: "GET", path: "/api/v1/setup", takesId: false, changesState: false, inSession: false },
  /** Gives the setup code, and opens the setup for this browser alone. The session is in a cookie no script reads. */
  openSetup: { method: "POST", path: "/api/v1/setup/open", takesId: false, changesState: true, inSession: false },
  /**
   * Says what the instance is to be called. It is called so only once a browser reached it under that name, and
   * another one can be said until then.
   */
  chooseName: { method: "POST", path: "/api/v1/setup/name", takesId: false, changesState: true, inSession: false },
  /**
   * What shows that a browser reached the instance under the name chosen for it. It is asked there, by the setup
   * page at the address, whose browser has to take the certificate of the name for that.
   */
  setupMark: { method: "GET", path: "/api/v1/setup/mark", takesId: false, changesState: false, inSession: false },
  /** Gives the instance its name, and its certificate for good. The setup page at the address ends with it. */
  confirmName: { method: "POST", path: "/api/v1/setup/name/confirm", takesId: false, changesState: true, inSession: false },
  /** Begins the registration of the first passkey, for this browser alone. */
  beginAdministrator: { method: "POST", path: "/api/v1/setup/administrator/challenge", takesId: false, changesState: false, inSession: false },
  /**
   * Stores that passkey with the key of this browser, and ends the setup. Both are stored, or neither is, and then
   * the setup goes on.
   */
  makeAdministrator: { method: "POST", path: "/api/v1/setup/administrator", takesId: false, changesState: true, inSession: false },
  /**
   * Gives the admin token, which root is given for the admin recovery code, and lets this browser alone make the
   * administrator another passkey. The recovery code itself is taken by no route.
   */
  openRecovery: { method: "POST", path: "/api/v1/admin/recovery/open", takesId: false, changesState: true, inSession: false },
  /** Begins the registration of that passkey, for this browser alone. */
  beginRecovery: { method: "POST", path: "/api/v1/admin/recovery/challenge", takesId: false, changesState: false, inSession: false },
  /**
   * Stores that passkey with the key of this browser, in the place of every passkey and device of the administrator,
   * whose sessions end. All of it is done, or nothing is.
   */
  recover: { method: "POST", path: "/api/v1/admin/recovery", takesId: false, changesState: true, inSession: false },
  /**
   * Gives the enrollment token, which root is given for the admin recovery code or for the passphrase of an adult, and
   * lets this browser alone make the passkey of the first member, or of the one who is added. It is told whom root
   * named. The token is looked at before anything is asked of that person.
   */
  openHostEnrollment: { method: "POST", path: "/api/v1/enrollment/host/open", takesId: false, changesState: true, inSession: false },
  /** Has this browser make that passkey. It can be asked again when none was made. */
  beginHostEnrollment: { method: "POST", path: "/api/v1/enrollment/host/challenge", takesId: false, changesState: false, inSession: false },
  /**
   * Brings that passkey and the key this browser has for the new member. A session of theirs opens, which does nothing
   * but this enrollment until it is finished. Nothing is stored yet.
   */
  enrollFromHost: { method: "POST", path: "/api/v1/enrollment/host", takesId: false, changesState: true, inSession: false },
  /**
   * Gives the token of a re-enrollment, which root is given for the passphrase of the member, and lets this browser alone
   * go on with it. The passphrase is asked for here too, and nothing of theirs changes before the last step.
   */
  openReenrollment: { method: "POST", path: "/api/v1/reenrollment/open", takesId: false, changesState: true, inSession: false },
  /** How far the re-enrollment of this browser is. */
  reenrollment: { method: "GET", path: "/api/v1/reenrollment", takesId: false, changesState: false, inSession: false },
  /** Shows with the passphrase of the member that they are there. A few wrong ones end the re-enrollment. */
  proveReenrollment: { method: "POST", path: "/api/v1/reenrollment/passphrase", takesId: false, changesState: true, inSession: false },
  /** Begins the passkey of the re-enrollment. It can be asked again until all is done, and the one before is over. */
  beginReenrollmentPasskey: { method: "POST", path: "/api/v1/reenrollment/challenge", takesId: false, changesState: false, inSession: false },
  /** Brings that passkey and the key this browser has for the member. Nothing is stored yet. */
  takeReenrollmentPasskey: { method: "POST", path: "/api/v1/reenrollment/passkey", takesId: false, changesState: true, inSession: false },
  /** Has a test sent to where the member is alerted, or to where they want to be. */
  testReenrollmentDestination: { method: "POST", path: "/api/v1/reenrollment/destination/test", takesId: false, changesState: true, inSession: false },
  /** Types what the test showed there. */
  confirmReenrollmentDestination: { method: "POST", path: "/api/v1/reenrollment/destination", takesId: false, changesState: true, inSession: false },
  /**
   * Ends the re-enrollment: the passkey and this browser are stored, every other passkey and device goes but for those
   * that are named here, and every session of the member ends. All of it is done, or nothing is.
   */
  completeReenrollment: { method: "POST", path: "/api/v1/reenrollment/complete", takesId: false, changesState: true, inSession: false },
  /**
   * Brings the key of a browser that is to be paired, with the pairing code that root was given at the host. The
   * same code and key again are answered as before. Any other code is refused in the same words.
   */
  openPairing: { method: "POST", path: "/api/v1/pairing/open", takesId: false, changesState: true, inSession: false },
  /** Whether the number of that browser was typed at the host, by the id it was given. */
  pairing: { method: "GET", path: "/api/v1/pairing", takesId: true, changesState: false, inSession: false },
  /** Begins a login. The server keeps nothing of it. */
  loginChallenge: { method: "POST", path: "/api/v1/login/challenge", takesId: false, changesState: false, inSession: false },
  /** Gives a paired device, by its id, what it signs to log its member in. */
  deviceNonce: { method: "GET", path: "/api/v1/login/device", takesId: true, changesState: false, inSession: false },
  /** Logs a member in, on a device that is paired with them. The session is in a cookie no script reads. */
  login: { method: "POST", path: "/api/v1/login", takesId: false, changesState: true, inSession: false },
  /** Begins the check of the passkey of the administrator, which opens no session. The server keeps nothing of it. */
  checkChallenge: { method: "POST", path: "/api/v1/check/challenge", takesId: false, changesState: false, inSession: false },
  /**
   * Gives the number that the command at the host asks for, to whoever has that passkey. To anybody else it says the
   * same whether the command runs or not.
   */
  checkPasskey: { method: "POST", path: "/api/v1/check", takesId: false, changesState: true, inSession: false },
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
  /**
   * Has a test notification sent to where whoever is logged in wants to be alerted. It is asked for again as often as
   * it takes, and nothing is kept before its reference came back.
   */
  testDestination: { method: "POST", path: "/api/v1/destination", takesId: false, changesState: true, inSession: true },
  /**
   * Has one sent to where the administrator is alerted already, once they came back and have to say whether that is
   * still theirs. Nothing is confirmed first, since nothing would change.
   */
  testDestinationAgain: { method: "POST", path: "/api/v1/admin/destination/again", takesId: false, changesState: false, inSession: true },
  /** Shows that the test notification arrived: from then on they are alerted there, and nowhere else. */
  confirmDestination: { method: "POST", path: "/api/v1/destination/confirm", takesId: false, changesState: true, inSession: true },
  /**
   * Makes the secret that opens the backups, for the administrator, once the setup waits for it. One that was shown
   * before and not confirmed is over.
   */
  beginBackupSecret: { method: "POST", path: "/api/v1/admin/setup/backup-secret", takesId: false, changesState: false, inSession: true },
  /** Shows that it was written down. Only then backups are made for it. */
  confirmBackupSecret: { method: "POST", path: "/api/v1/admin/setup/backup-secret/confirm", takesId: false, changesState: true, inSession: true },
  /**
   * Asks to have the admin recovery code replaced, which was lost or read by somebody else. Nothing changes before
   * the administrator confirmed it, and the code there is works until the server has made the next one.
   */
  replaceRecoveryCode: { method: "POST", path: "/api/v1/admin/recovery-code/replace", takesId: false, changesState: false, inSession: true },
  /**
   * Asks to enroll the first member, for the administrator, once the setup waits for it. Nothing begins before they
   * confirmed whose name it is. One that was begun before and not finished is over then, and leaves nothing.
   */
  beginEnrollment: { method: "POST", path: "/api/v1/enrollment", takesId: false, changesState: true, inSession: true },
  /**
   * Has this browser make the passkey of the member whose enrollment the administrator confirmed in this session. It
   * can be asked again when none was made.
   */
  beginMemberPasskey: { method: "POST", path: "/api/v1/enrollment/passkey/begin", takesId: false, changesState: false, inSession: true },
  /**
   * Brings the passkey of the new member and the key this browser has for them. The session of the administrator ends,
   * and one of the new member opens, which does nothing but this enrollment until it is finished. Nothing is stored yet.
   */
  openEnrollment: { method: "POST", path: "/api/v1/enrollment/passkey", takesId: false, changesState: true, inSession: true },
  /** Chooses the passphrase of the new member. */
  setPassphrase: { method: "POST", path: "/api/v1/enrollment/passphrase", takesId: false, changesState: true, inSession: true },
  /** Makes the recovery secret of the new member. One that was shown before and not confirmed is over. */
  beginRecoverySecret: { method: "POST", path: "/api/v1/enrollment/recovery-secret", takesId: false, changesState: false, inSession: true },
  /** Shows that it was written down. */
  confirmRecoverySecret: { method: "POST", path: "/api/v1/enrollment/recovery-secret/confirm", takesId: false, changesState: true, inSession: true },
  /** Has a test notification sent to where the new member wants to be alerted. */
  testMemberDestination: { method: "POST", path: "/api/v1/enrollment/destination", takesId: false, changesState: true, inSession: true },
  /** Shows that it arrived, which finishes the enrollment: the member is stored whole, signed in and unlocked. */
  finishEnrollment: { method: "POST", path: "/api/v1/enrollment/finish", takesId: false, changesState: true, inSession: true },
  /** Unlocks the data of the member with their passphrase, or has it stay unlocked until another time. */
  unlock: { method: "POST", path: "/api/v1/unlock", takesId: false, changesState: true, inSession: true },
  /** Locks it at once, wherever it was unlocked. */
  lock: { method: "POST", path: "/api/v1/lock", takesId: false, changesState: true, inSession: true },
  /** What somebody sees of their own account: their passkeys, their devices and where they are alerted. */
  profile: { method: "GET", path: "/api/v1/profile", takesId: false, changesState: false, inSession: true },
  /** Changes the language of the member, on every device of theirs. Nothing is confirmed for it. */
  setLanguage: { method: "POST", path: "/api/v1/profile/language", takesId: false, changesState: true, inSession: true },
  /** Begins another passkey for whoever is logged in. */
  beginPasskey: { method: "POST", path: "/api/v1/profile/passkeys/begin", takesId: false, changesState: false, inSession: true },
  /** Brings it. It is theirs once they confirmed it with one that they have. */
  addPasskey: { method: "POST", path: "/api/v1/profile/passkeys/add", takesId: false, changesState: true, inSession: true },
  /** Asks to remove a passkey. The last one is not removed. */
  removePasskey: { method: "POST", path: "/api/v1/profile/passkeys/remove", takesId: false, changesState: true, inSession: true },
  /** Asks for another passphrase in the place of the one there is, of a member whose data is unlocked. */
  changePassphrase: { method: "POST", path: "/api/v1/profile/passphrase", takesId: false, changesState: true, inSession: true },
  /** Shows that the next recovery secret was written down, where the keys of the member change too. */
  confirmNewRecoverySecret: { method: "POST", path: "/api/v1/profile/passphrase/recovery-secret", takesId: false, changesState: true, inSession: true },
  /** Logs out. */
  logout: { method: "POST", path: "/api/v1/logout", takesId: false, changesState: true, inSession: true },
  /** Confirms a request that waits for it, which the server then executes. */
  stepUp: { method: "POST", path: "/api/v1/step-up", takesId: false, changesState: true, inSession: true },
  /** The private destinations, for the instance admin. */
  privateDestinations: { method: "GET", path: "/api/v1/private-destinations", takesId: false, changesState: false, inSession: true },
  /**
   * Asks to name a private destination, in the place of the one of that host and port. Nothing is changed before
   * the instance admin confirmed it.
   */
  namePrivateDestination: { method: "POST", path: "/api/v1/private-destinations/name", takesId: false, changesState: true, inSession: true },
  /** Asks to take a private destination back. Nothing is changed before the instance admin confirmed it. */
  removePrivateDestination: { method: "POST", path: "/api/v1/private-destinations/remove", takesId: false, changesState: true, inSession: true },
  /** The adults who were added and wait, for the adults of the household and for who waits. */
  pendingAdditions: { method: "GET", path: "/api/v1/additions", takesId: false, changesState: false, inSession: true },
  /** Asks to refuse an adult who was added. Nothing is changed before the adult who asks confirmed it. */
  refuseAddition: { method: "POST", path: "/api/v1/additions/refuse", takesId: false, changesState: true, inSession: true },
  /** Asks to take over an addition whose adult is suspended. Nothing is changed before the adult who asks confirmed it. */
  takeOverAddition: { method: "POST", path: "/api/v1/additions/take-over", takesId: false, changesState: true, inSession: true },
  /** The members, for the instance admin. */
  members: { method: "GET", path: "/api/v1/members", takesId: false, changesState: false, inSession: true },
  /** The browsers and other devices that are paired with the member who asks. */
  devices: { method: "GET", path: "/api/v1/devices", takesId: false, changesState: false, inSession: true },
  /** Removes one of them, with its sessions. It is done at once: it takes access away alone. */
  removeDevice: { method: "POST", path: "/api/v1/devices/remove", takesId: false, changesState: true, inSession: true },
  /** The remote audit sink, for the instance admin. */
  auditSink: { method: "GET", path: "/api/v1/audit-sink", takesId: false, changesState: false, inSession: true },
  /**
   * Asks to set the remote audit sink, in the place of the one there is. Nothing is changed before the instance
   * admin confirmed it.
   */
  setAuditSink: { method: "POST", path: "/api/v1/audit-sink/set", takesId: false, changesState: true, inSession: true },
  /** Asks to remove the remote audit sink. Nothing is changed before the instance admin confirmed it. */
  removeAuditSink: { method: "POST", path: "/api/v1/audit-sink/remove", takesId: false, changesState: true, inSession: true },
  /** The last entries of the audit log that the member may read, and what says how the whole log stands. */
  auditLog: { method: "GET", path: "/api/v1/audit-log", takesId: false, changesState: false, inSession: true },
  /** Those before, for the `before` of a page that this member was given. */
  auditLogBefore: { method: "GET", path: "/api/v1/audit-log/before", takesId: true, changesState: false, inSession: true },
  /** Whether the server trusts its clock, or an adult has to look at it. */
  clock: { method: "GET", path: "/api/v1/clock", takesId: false, changesState: false, inSession: true },
  /** Asks to acknowledge that the clock jumped. Nothing is changed before the adult confirmed it. */
  acknowledgeClock: { method: "POST", path: "/api/v1/clock/acknowledge", takesId: false, changesState: true, inSession: true },
  /** The alerts for the account of the session. */
  alerts: { method: "GET", path: "/api/v1/alerts", takesId: false, changesState: false, inSession: true },
  /** How many of them it did not mark as seen. */
  unseenAlerts: { method: "GET", path: "/api/v1/alerts/unseen", takesId: false, changesState: false, inSession: true },
  /** Marks alerts as seen, for this account alone. It acknowledges nothing of what they are about. */
  markAlertsSeen: { method: "POST", path: "/api/v1/alerts/seen", takesId: false, changesState: true, inSession: true },
  /** Whether the kill switch holds. */
  killSwitch: { method: "GET", path: "/api/v1/kill-switch", takesId: false, changesState: false, inSession: true },
  /** Triggers the kill switch, at once and without a confirmation by the server. */
  triggerKillSwitch: { method: "POST", path: "/api/v1/kill-switch/trigger", takesId: false, changesState: true, inSession: true },
  /** Asks to resume after the kill switch. Nothing is changed before the adult confirmed it. */
  resume: { method: "POST", path: "/api/v1/kill-switch/resume", takesId: false, changesState: true, inSession: true },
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
var oneTimeTokenLength = 28;
var pairing = {
  codeLength: 11,
  sentLength: 7,
  codeMinutes: 2,
  numberLength: 12,
  numberDomain: "vilicus/v1/pair-number"
};
var enrollmentMinutes = { idle: 15, whole: 60 };

// src/api/values.ts
var UINT64_END = 2n ** 64n;
var ALPHABET = { alphabet: "base64url" };
function newCallId() {
  return crypto.randomUUID();
}
function timestampFromDate(date) {
  const text2 = date.toISOString();
  if (!/^[0-9]{4}-/.test(text2)) {
    throw new RangeError("not an instant from year 0 to 9999");
  }
  return text2;
}
function dateFromTimestamp(text2) {
  const date = new Date(text2);
  if (timestampFromDate(date) !== text2) {
    throw new RangeError("not an instant in UTC with its milliseconds");
  }
  return date;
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
function possessionBytes(context, key) {
  return joined(encoder.encode(signing.possessionDomain), sized(context), key);
}
function numberBytes(key) {
  return joined(encoder.encode(pairing.numberDomain), key);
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
      let isOver2 = false;
      const asked = act(transaction.objectStore(STORE));
      transaction.addEventListener("complete", () => {
        isOver2 = true;
        resolve(asked.result);
      });
      transaction.addEventListener("abort", () => {
        isOver2 = true;
        reject(transaction.error);
      });
      late.addEventListener("abort", () => {
        if (!isOver2) {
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
var DEVICES = { administrator: "device_administrator", member: "device_member" };
var COMING_BACK = "device_coming_back";
var kept = {
  comingBack: () => inStore("readonly", (store) => store.get(COMING_BACK)),
  keepComingBack: (device) => inStore("readwrite", (store) => store.put(device, COMING_BACK)),
  forgetComingBack: () => inStore("readwrite", (store) => store.delete(COMING_BACK)),
  /** Has it take the place of the one there was for a member, if there is one. Both are written, or neither. */
  settleComingBack: () => inStore("readwrite", (store) => {
    const reading = store.get(COMING_BACK);
    reading.addEventListener("success", () => {
      const device = reading.result;
      if (device !== void 0) {
        store.put(device, DEVICES.member);
        store.delete(COMING_BACK);
      }
    });
    return reading;
  }),
  device: (owner) => inStore("readonly", (store) => store.get(DEVICES[owner])),
  session: () => inStore("readonly", (store) => store.get("session")),
  keepDevice: (owner, device) => inStore("readwrite", (store) => store.put(device, DEVICES[owner])),
  forgetDevice: (owner) => inStore("readwrite", (store) => store.delete(DEVICES[owner])),
  keepSession: (session) => inStore("readwrite", (store) => store.put(session, "session")),
  forgetSession: () => inStore("readwrite", (store) => store.delete("session")),
  /** The session with its next counter, which nobody else is given: {@link atOnce} waits for no turn. */
  countUp: async () => {
    const next = (session) => ({ ...session, counter: session.counter + 1n });
    const before = await inStore("readwrite", (store) => {
      const reading = store.get("session");
      reading.addEventListener("success", () => {
        const session = reading.result;
        if (session !== void 0) {
          store.put(next(session), "session");
        }
      });
      return reading;
    });
    return before === void 0 ? void 0 : next(before);
  },
  /** Gives the session its id `id`, unless it has it already: its counter began again when it was given. */
  renewSession: (id) => inStore("readwrite", (store) => {
    const reading = store.get("session");
    reading.addEventListener("success", () => {
      const session = reading.result;
      if (session.id !== id) {
        store.put({ id, counter: 0n, owner: session.owner }, "session");
      }
    });
    return reading;
  })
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
    const session = await kept.countUp();
    if (session === void 0) {
      const devices = [await kept.device("member"), await kept.device("administrator")];
      return { kind: "unsigned", why: devices.some((device2) => device2 !== void 0) ? "no_session" : "not_paired" };
    }
    const device = await kept.device(session.owner);
    if (device === void 0) {
      return { kind: "unsigned", why: "not_paired" };
    }
    const { counter } = session;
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
var turn = {
  sign,
  renew: async (id) => {
    await kept.renewSession(id);
  },
  open: async (id, owner) => {
    await kept.keepSession({ id, counter: 0n, owner });
  }
};
function inTurn(act) {
  return alone(() => act(turn));
}
function atOnce(act) {
  return act(turn);
}
async function ownDevices() {
  try {
    const [administrator, member] = [await kept.device("administrator"), await kept.device("member")];
    return { kind: "read", devices: { ...administrator && { administrator }, ...member && { member } } };
  } catch (error) {
    return unkept(error);
  }
}
async function memberHere() {
  const own = await ownDevices();
  if (own.kind === "unsigned") {
    return own;
  }
  const { member } = own.devices;
  return { kind: member === void 0 ? "none" : member.isUnsettled ? "unsettled" : "enrolled" };
}
async function ownSession() {
  try {
    return await kept.session() ?? null;
  } catch {
    return null;
  }
}
async function memberIsEnrolled() {
  try {
    await alone(async () => {
      const device = await kept.device("member");
      if (device?.isUnsettled) {
        await kept.keepDevice("member", { ...device, isUnsettled: false });
      }
    });
  } catch {
  }
}
async function forgetMember() {
  try {
    await alone(async () => {
      const [session, member] = [await kept.session(), await kept.device("member")];
      if (session?.owner === "administrator" && member?.isUnsettled) {
        await kept.forgetDevice("member");
      }
    });
  } catch {
  }
}
async function forgetRemoved(id) {
  try {
    await alone(async () => {
      const [session, member] = [await kept.session(), await kept.device("member")];
      if (member?.id !== id) {
        return;
      }
      if (session?.owner === "member") {
        await kept.forgetSession();
      }
      await kept.forgetDevice("member");
    });
  } catch {
  }
}
async function hasComingBack() {
  try {
    return await kept.comingBack() !== void 0;
  } catch {
    return false;
  }
}
async function forgetComingBack() {
  await kept.forgetComingBack();
}
async function settleComingBack() {
  try {
    await kept.settleComingBack();
    return await kept.device("member") !== void 0;
  } catch {
    return false;
  }
}
async function keepsAnything() {
  try {
    await inStore("readwrite", (store) => store.put(true, "tried"));
    return navigator.locks === void 0 ? { kind: "unsigned", why: "too_old" } : null;
  } catch (error) {
    return unkept(error);
  }
}
async function proofFor(owner, { token, nonce }) {
  const { id, key } = await kept.device(owner);
  return { device: id, token, signature: await signatureOf(key, openingBytes(id, bytesFromBase64Url(nonce))) };
}
function openSession(login, idOf, owner) {
  return alone(async () => {
    const result = await login();
    const id = idOf(result);
    if (id !== null) {
      await kept.keepSession({ id, counter: 0n, owner });
    }
    return result;
  });
}
async function newDevice(context) {
  const { publicKey, privateKey } = await crypto.subtle.generateKey(ALGORITHM, false, ["sign", "verify"]);
  const key = new Uint8Array(await crypto.subtle.exportKey("raw", publicKey));
  return {
    key: base64UrlFromBytes(key),
    proof: await signatureOf(privateKey, possessionBytes(context, key)),
    keep: async (owner, device) => {
      await kept.keepDevice(owner, { ...device, key: privateKey });
      void navigator.storage.persist();
    },
    keepComingBack: async (device) => {
      await kept.keepComingBack({ ...device, key: privateKey });
      void navigator.storage.persist();
    }
  };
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
var REACHING_MS = 15e3;
async function readAtName(host, { method, path }, isAnswer) {
  try {
    const response = await fetch(`https://${host}${path}`, {
      method,
      mode: "cors",
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(REACHING_MS)
    });
    return outcomeOf(response.ok, await response.json(), isAnswer);
  } catch {
    return { kind: "no_answer" };
  }
}
function outcomeOf(isOk, body, isAnswer) {
  if (isOk) {
    return isAnswer(body) ? { kind: "answered", answer: body } : { kind: "no_answer" };
  }
  return isApiError(body) ? { kind: "refused", error: body } : { kind: "no_answer" };
}
function readAgain(signal, route, isAnswer, ...id) {
  return ask(route, `${[route.path, ...id].join("/")}?${byItself}`, null, isAnswer, signal);
}
async function openStream({ method, path }, signal) {
  let isLate = false;
  try {
    const sent = await inTurn(
      (turn2) => inTime(OPEN_MS, (late) => {
        late.addEventListener("abort", () => {
          isLate = true;
        });
        const both = AbortSignal.any([signal, late]);
        return sendInTurn(turn2, method, `${path}?${byItself}`, null, () => both);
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
var AT_ONCE_MS = 15e3;
var AT_ONCE_TIMES = 3;
async function changeAtOnce({ method, path }, body, isAnswer) {
  const late = AbortSignal.timeout(AT_ONCE_MS);
  try {
    for (let time = 1; time <= AT_ONCE_TIMES; time += 1) {
      const call = { call_id: newCallId(), body };
      const sent = await atOnce((turn2) => sendInTurn(turn2, method, path, JSON.stringify(call), () => late));
      if (sent.kind === "unsigned") {
        return sent;
      }
      const outcome = outcomeOf(sent.response.ok, await sent.response.json(), isAnswer);
      if (outcome.kind !== "refused" || outcome.error.code !== "request.replayed") {
        return outcome;
      }
    }
  } catch {
  }
  return { kind: "no_answer" };
}
async function changeSession({ method, path }, body, isAnswer, owner, keep) {
  const call = { call_id: newCallId(), body };
  const limit = () => within(never, ANSWER_MS);
  try {
    return await inTurn(async (turn2) => {
      const unkept2 = await keep();
      if (unkept2 !== null) {
        return unkept2;
      }
      const sent = await sendInTurn(turn2, method, path, JSON.stringify(call), limit);
      if (sent.kind === "unsigned") {
        return sent;
      }
      const outcome = outcomeOf(sent.response.ok, await sent.response.json(), isAnswer);
      if (outcome.kind === "answered") {
        await turn2.open(outcome.answer.session, owner);
      }
      return outcome;
    });
  } catch {
    return { kind: "no_answer" };
  }
}
async function sendInTurn(turn2, method, path, json, limit) {
  const send = (signature) => sendOnce(method, path, json, signature, limit());
  let mayRepeat = json === null;
  let mayRenew = path !== routes.sessionId.path;
  for (; ; ) {
    const signed = await turn2.sign(method, path, json ?? "");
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
      const told = await sendInTurn(turn2, sessionId.method, sessionId.path, null, limit);
      if (told.kind === "unsigned" || !told.response.ok) {
        return told;
      }
      await turn2.renew(sessionIdIn(await told.response.json()));
    } else {
      return { kind: "sent", response };
    }
  }
}
async function useNewId(turn2) {
  const { method, path } = routes.session;
  try {
    await inTime(NEW_ID_MS, (late) => sendInTurn(turn2, method, path, null, () => late));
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
    const sent = inSession ? await inTurn(async (turn2) => {
      const answered = await sendInTurn(turn2, method, path, json, limit);
      if (answered.kind === "sent" && bringsPasskey(path)) {
        await useNewId(turn2);
      }
      return answered;
    }) : { kind: "sent", response: await sendOnce(method, path, json, [], limit()) };
    if (sent.kind === "unsigned") {
      return sent;
    }
    const { response } = sent;
    return outcomeOf(response.ok, await response.json(), isAnswer);
  } catch {
    return { kind: "no_answer" };
  }
}
function isInstanceState(value) {
  return hasFields(value) && typeof value["bootstrap_complete"] === "boolean" && (value["is_proxy_silent"] === void 0 || typeof value["is_proxy_silent"] === "boolean") && (value["is_unconfirmed"] === void 0 || typeof value["is_unconfirmed"] === "boolean");
}
function isLoginChallenge(value) {
  return hasFields(value) && typeof value["token"] === "string" && typeof value["challenge"] === "string" && typeof value["rp_id"] === "string" && typeof value["timeout_seconds"] === "number";
}
function isSessionState(value) {
  return hasFields(value) && typeof value["member"] === "string" && typeof value["proof_minutes"] === "number" && isAccount(value["account"]) && (value["setup"] === void 0 || isSetupStep(value["setup"])) && (value["enrollment"] === void 0 || isEnrollmentStep(value["enrollment"])) && isOptionalNumber(value["enrollment_seconds_left"]) && Array.isArray(value["notices"]) && value["notices"].every(isAccountNotice);
}
var NOTICE_KINDS = {
  one_passkey: null,
  no_destination: null
};
var isAccountNotice = (value) => hasFields(value) && typeof value["kind"] === "string" && Object.hasOwn(NOTICE_KINDS, value["kind"]);
function isAccount(value) {
  if (!hasFields(value)) {
    return false;
  }
  return value["kind"] === "administrator" || value["kind"] === "member" && isMemberAccount(value["value"]);
}
function isMemberAccount(value) {
  return hasFields(value) && typeof value["name"] === "string" && typeof value["language"] === "string" && typeof value["window_minutes"] === "number" && typeof value["has_household"] === "boolean" && isOptionalNumber(value["unlocked_minutes"]);
}
var ENROLLMENT_KINDS = {
  passphrase: null,
  recovery_secret: null,
  destination: null
};
function isEnrollmentStep(value) {
  if (!hasFields(value) || typeof value["kind"] !== "string" || !Object.hasOwn(ENROLLMENT_KINDS, value["kind"])) {
    return false;
  }
  return value["kind"] !== "destination" || hasFields(value["value"]) && isOptionalServer(value["value"]["server"]);
}
var isOptionalServer = (value) => value === void 0 || hasFields(value) && typeof value["host"] === "string" && typeof value["port"] === "number";
var STEP_KINDS = {
  server: null,
  signed_in: null,
  destination: null,
  backup_secret: null,
  destination_again: null,
  first_member: null,
  other_household: null
};
function isSetupStep(value) {
  if (!hasFields(value) || typeof value["kind"] !== "string" || !Object.hasOwn(STEP_KINDS, value["kind"])) {
    return false;
  }
  return value["kind"] !== "server" || hasFields(value["value"]) && isOptionalText(value["value"]["number"]) && typeof value["value"]["has_code"] === "boolean";
}
var isOptionalNumber = (value) => value === void 0 || typeof value === "number";
var isOptionalText = (value) => value === void 0 || typeof value === "string";
function isShownSecret(value) {
  return hasFields(value) && typeof value["secret"] === "string" && Array.isArray(value["groups"]) && value["groups"].every((group) => typeof group === "number");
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
var SETUP_KINDS = {
  code_needed: null,
  name_needed: null,
  name_chosen: null,
  named: null
};
function isCheckNumber(value) {
  return hasFields(value) && typeof value["number"] === "string";
}
function isSetupEnd(value) {
  return hasFields(value) && value["kind"] === "ended";
}
var RECOVERY_KINDS = {
  passkey_next: null,
  recovered: null
};
function isRecoveryStep(value) {
  return hasFields(value) && typeof value["kind"] === "string" && Object.hasOwn(RECOVERY_KINDS, value["kind"]);
}
function isNewMember(value) {
  return hasFields(value) && typeof value["name"] === "string" && typeof value["language"] === "string";
}
function isNamedMember(value) {
  return hasFields(value) && isNewMember(value["member"]) && isOptionalNumber(value["seconds_left"]);
}
function isNewPasskey(value) {
  return isToMake(value) && typeof value["device"] === "string" && isOptionalText(value["name"]) && isOptionalNumber(value["seconds_left"]);
}
function isAnotherPasskey(value) {
  return isToMake(value) && Array.isArray(value["held"]) && value["held"].every((one) => typeof one === "string");
}
function isReenrollmentPasskey(value) {
  return hasFields(value) && isAnotherPasskey(value["asked"]) && typeof value["device"] === "string";
}
var REENROLLMENT_KINDS = {
  passphrase: null,
  passkey: null,
  destination: null,
  keep: null,
  done: null
};
function isReenrollmentStep(value) {
  if (!hasFields(value) || typeof value["kind"] !== "string" || !Object.hasOwn(REENROLLMENT_KINDS, value["kind"])) {
    return false;
  }
  const { kind, value: of } = value;
  switch (kind) {
    case "destination":
      return hasFields(of) && (of["stored"] === void 0 || isOwnDestination(of["stored"])) && isOptionalServer(of["server"]);
    case "keep":
      return hasFields(of) && Array.isArray(of["passkeys"]) && of["passkeys"].every(isOwnPasskey) && isDeviceList(of);
    default:
      return true;
  }
}
function isReenrollment(value) {
  return hasFields(value) && typeof value["name"] === "string" && typeof value["language"] === "string" && typeof value["seconds_left"] === "number" && isReenrollmentStep(value["step"]);
}
function isToMake(value) {
  return hasFields(value) && typeof value["registration"] === "string" && typeof value["challenge"] === "string" && typeof value["rp_id"] === "string" && typeof value["user_handle"] === "string" && typeof value["timeout_seconds"] === "number" && Array.isArray(value["algorithms"]) && value["algorithms"].every(
    (one) => hasFields(one) && (one["kind"] === "es256" || one["kind"] === "rs256")
  );
}
function isPendingDevice(value) {
  return hasFields(value) && typeof value["device"] === "string";
}
var PAIRING_KINDS = {
  waiting: null,
  paired: null,
  over: null
};
function isPairingState(value) {
  return hasFields(value) && typeof value["kind"] === "string" && Object.hasOwn(PAIRING_KINDS, value["kind"]) && (value["kind"] !== "paired" || hasFields(value["value"]) && typeof value["value"]["user_handle"] === "string");
}
function isSetupMark(value) {
  return hasFields(value) && typeof value["mark"] === "string";
}
function isSetupState(value) {
  return hasFields(value) && typeof value["kind"] === "string" && Object.hasOwn(SETUP_KINDS, value["kind"]);
}
function isChanged(value) {
  return hasFields(value) && typeof value["everything"] === "boolean" && Array.isArray(value["records"]) && value["records"].every(
    (record) => hasFields(record) && typeof record["id"] === "string" && typeof record["version"] === "string"
  );
}
function isStepUpPrompt(value) {
  return hasFields(value) && typeof value["request_id"] === "string" && typeof value["request"] === "string" && typeof value["challenge"] === "string" && typeof value["rp_id"] === "string" && typeof value["timeout_seconds"] === "number";
}
function isDestinationNext(value) {
  return hasFields(value) && (value["kind"] === "typed" || value["kind"] === "confirmed" && isStepUpPrompt(value["value"]));
}
function isPassphraseNext(value) {
  return hasFields(value) && (value["kind"] === "recovery_secret" && isShownSecret(value["value"]) || value["kind"] === "confirmed" && isStepUpPrompt(value["value"]));
}
var isOwnPasskey = (one) => hasFields(one) && typeof one["credential"] === "string" && typeof one["registered_at"] === "string" && ["string", "undefined"].includes(typeof one["signed_in_at"]) && typeof one["is_synced"] === "boolean";
var isOwnDestination = (one) => hasFields(one) && typeof one["host"] === "string" && typeof one["port"] === "number" && typeof one["language"] === "string" && typeof one["confirmed_at"] === "string" && typeof one["is_failing"] === "boolean";
function isProfile(value) {
  return hasFields(value) && Array.isArray(value["passkeys"]) && value["passkeys"].every(isOwnPasskey) && typeof value["devices"] === "number" && (value["destination"] === void 0 || isOwnDestination(value["destination"]));
}
function isNamedDestinations(value) {
  const isOne = (one) => hasFields(one) && typeof one["host"] === "string" && typeof one["port"] === "number" && typeof one["range"] === "string" && typeof one["named_at"] === "string";
  return hasFields(value) && Array.isArray(value["destinations"]) && value["destinations"].every(isOne);
}
var ADDITION_ENDS = {
  delay: true,
  unreached: true,
  adult_suspended: true,
  suspended: false,
  orphaned: false,
  unchecked: false,
  due: false
};
function isPendingAdditions(value) {
  const isState = (state) => hasFields(state) && Object.entries(ADDITION_ENDS).some(
    ([kind, hasEnd]) => state["kind"] === kind && (!hasEnd || hasFields(state["value"]) && typeof state["value"]["ends_at"] === "string")
  );
  const isOne = (one) => hasFields(one) && typeof one["member"] === "string" && typeof one["name"] === "string" && ["undefined", "string"].includes(typeof one["added_by"]) && typeof one["is_own"] === "boolean" && typeof one["may_refuse"] === "boolean" && typeof one["enrolled_at"] === "string" && typeof one["is_checked"] === "boolean" && isState(one["state"]);
  return hasFields(value) && Array.isArray(value["additions"]) && value["additions"].every(isOne);
}
function isMemberList(value) {
  const isOne = (one) => hasFields(one) && typeof one["name"] === "string" && typeof one["is_unlocked"] === "boolean" && typeof one["is_suspended"] === "boolean" && typeof one["is_waiting"] === "boolean";
  return hasFields(value) && Array.isArray(value["members"]) && value["members"].every(isOne);
}
function isDeviceList(value) {
  const isOne = (one) => hasFields(one) && typeof one["id"] === "string" && typeof one["paired_at"] === "string" && ["undefined", "string"].includes(typeof one["signed_in_at"]) && typeof one["is_signed_in"] === "boolean" && typeof one["is_this"] === "boolean";
  return hasFields(value) && Array.isArray(value["devices"]) && value["devices"].every(isOne);
}
function isRemovedDevice(value) {
  return hasFields(value) && typeof value["was_this"] === "boolean";
}
function isSinkStatus(value) {
  const isInForce = (sink) => hasFields(sink) && typeof sink["host"] === "string" && typeof sink["port"] === "number" && typeof sink["set_at"] === "string" && ["undefined", "string"].includes(typeof sink["taken_at"]) && ["undefined", "string"].includes(typeof sink["failing_since"]);
  return hasFields(value) && (value["sink"] === void 0 || isInForce(value["sink"]));
}
var AUDITED_FOR = { own: null, at_host: null, itself: null, nobody: null, administrator: null, somebody_else: null };
var OUTCOMES = { done: null, refused: null, failed: null, unknown: null };
var TAKING = { absent: null, not_yet: null, takes: null, takes_nothing: null };
var isOfKind = (kinds, withText, value) => hasFields(value) && typeof value["kind"] === "string" && Object.hasOwn(kinds, value["kind"]) && (!withText.includes(value["kind"]) || typeof value["value"] === "string");
function isAuditedAction(value) {
  const isServer = (server) => hasFields(server) && typeof server["host"] === "string" && typeof server["port"] === "number" && isOptionalText(server["range"]);
  return hasFields(value) && typeof value["at"] === "string" && typeof value["principal"] === "string" && typeof value["name"] === "string" && typeof value["tier"] === "string" && isOfKind(AUDITED_FOR, [], value["whose"]) && isOfKind(OUTCOMES, ["refused", "failed"], value["outcome"]) && isOptionalText(value["parameters_hash"]) && (value["server"] === void 0 || isServer(value["server"]));
}
function isAuditView(value) {
  return hasFields(value) && Array.isArray(value["entries"]) && value["entries"].every(isAuditedAction) && isOptionalText(value["before"]) && typeof value["head_hash"] === "string" && isOfKind(TAKING, ["takes", "takes_nothing"], value["sink"]);
}
function isClockStatus(value) {
  const isOne = (suspended) => hasFields(suspended) && typeof suspended["suspension"] === "string" && typeof suspended["last_doubt"] === "string" && typeof suspended["cause"] === "string" && ["undefined", "string"].includes(typeof suspended["before"]) && typeof suspended["after"] === "string" && typeof suspended["is_measured"] === "boolean" && typeof suspended["is_own"] === "boolean" && typeof suspended["may_acknowledge"] === "boolean" && Array.isArray(suspended["delays"]);
  return hasFields(value) && typeof value["now"] === "string" && (value["suspended"] === void 0 || isOne(value["suspended"]));
}
var isUint64 = (value) => typeof value === "string" && /^\d{1,20}$/.test(value);
function isUnseenAlerts(value) {
  return hasFields(value) && isUint64(value["all"]) && isUint64(value["security"]);
}
function isAlertList(value) {
  const isSubject = (subject) => hasFields(subject) && typeof subject["kind"] === "string" && hasFields(subject["value"]) && typeof subject["value"]["kind"] === "string" && (subject["value"]["value"] === void 0 || hasFields(subject["value"]["value"]));
  const isOne = (one) => hasFields(one) && isUint64(one["id"]) && isSubject(one["subject"]) && typeof one["is_security"] === "boolean" && typeof one["raised_at"] === "string" && typeof one["last_raised_at"] === "string" && isUint64(one["times"]) && ["undefined", "string"].includes(typeof one["over_at"]) && typeof one["is_seen"] === "boolean";
  return hasFields(value) && Array.isArray(value["alerts"]) && value["alerts"].every(isOne) && isUnseenAlerts(value["left_out"]) && isUint64(value["left_out_seen"]) && typeof value["is_waiting"] === "boolean" && isUint64(value["passkeys"]) && isUint64(value["devices"]);
}
function isLogoutScope(value) {
  return hasFields(value) && value["kind"] === "this_session";
}
function isLockScope(value) {
  return hasFields(value) && value["kind"] === "own_data";
}
function isKillSwitchScope(value) {
  return hasFields(value) && value["kind"] === "everything";
}
function isKillSwitchStatus(value) {
  const isOne = (held) => hasFields(held) && typeof held["switch"] === "string" && ["undefined", "string"].includes(typeof held["since"]) && typeof held["is_kept"] === "boolean" && typeof held["may_lift"] === "boolean";
  return hasFields(value) && (value["in_force"] === void 0 || isOne(value["in_force"]));
}
function isStepUpResult(value) {
  return hasFields(value) && value["kind"] === "done";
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

// src/api/cbor.ts
var MAX_DEPTH = 32;
function decodeCbor(bytes) {
  let next = 0;
  const taken = (count) => {
    const from = next;
    if (count > bytes.length - from) {
      throw new RangeError("the bytes end too early");
    }
    next = from + count;
    return bytes.slice(from, next);
  };
  const numberOf2 = (short) => {
    if (short < 24) {
      return BigInt(short);
    }
    if (short > 27) {
      throw new RangeError("a length that is not said");
    }
    const width = 2 ** (short - 24);
    let whole = 0n;
    for (const byte of taken(width)) {
      whole = whole * 256n + BigInt(byte);
    }
    if (whole < (width === 1 ? 24n : 2n ** BigInt(4 * width))) {
      throw new RangeError("a number in more bytes than it needs");
    }
    return whole;
  };
  const valueWithin = (depth) => {
    const [first = 0] = taken(1);
    const kind = first >> 5;
    if (kind === 7) {
      return simpleOf(first);
    }
    const whole = numberOf2(first & 31);
    switch (kind) {
      case 0:
        return whole;
      case 1:
        if (whole >= 2n ** 63n) {
          throw new RangeError("an integer below the least one");
        }
        return -1n - whole;
      case 2:
        return taken(Number(whole));
      case 3:
        return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(taken(Number(whole)));
      case 4:
        return itemsWithin(depth, Number(whole));
      case 5:
        return fieldsWithin(depth, Number(whole));
      default:
        throw new RangeError("a tag");
    }
  };
  const itemsWithin = (depth, count) => {
    if (depth === 0) {
      throw new RangeError("too deep");
    }
    const items = [];
    for (let index = 0; index < count; index += 1) {
      items.push(valueWithin(depth - 1));
    }
    return items;
  };
  const fieldsWithin = (depth, count) => {
    if (depth === 0) {
      throw new RangeError("too deep");
    }
    const fields = [];
    let before = new Uint8Array();
    for (let index = 0; index < count; index += 1) {
      const from = next;
      const key = valueWithin(depth - 1);
      if (typeof key !== "string") {
        throw new RangeError("a key that is no text");
      }
      const encoded = bytes.slice(from, next);
      if (!isBefore(before, encoded)) {
        throw new RangeError("keys out of their order");
      }
      before = encoded;
      fields.push([key, valueWithin(depth - 1)]);
    }
    return new Map(fields);
  };
  const value = valueWithin(MAX_DEPTH);
  if (next !== bytes.length) {
    throw new RangeError("bytes after the value");
  }
  return value;
}
function simpleOf(first) {
  switch (first) {
    case 244:
      return false;
    case 245:
      return true;
    case 246:
      return null;
    default:
      throw new RangeError("a value that no record has");
  }
}
function isBefore(one, other) {
  for (const [index, byte] of one.entries()) {
    const beside = other.at(index);
    if (byte !== beside) {
      return beside !== void 0 && byte < beside;
    }
  }
  return one.length < other.length;
}
function fieldsOf(record, keys) {
  if (!(record instanceof Map) || record.size !== keys.length || keys.some((key) => !record.has(key))) {
    throw new RangeError("not the fields of this record");
  }
  return (key) => record.get(key);
}
function textOf(value) {
  if (typeof value !== "string") {
    throw new RangeError("not a text");
  }
  return { foreign: value };
}
function bytesOf(value) {
  if (!(value instanceof Uint8Array)) {
    throw new RangeError("not bytes");
  }
  return value;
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

// src/asked.ts
function readingOf(asked, actionName, understand) {
  const given = { ...asked };
  try {
    const field = fieldsOf(decodeCbor(bytesFromBase64Url(given.request)), ["id", "member", "action", "parameters"]);
    if (textOf(field("action")).foreign !== actionName) {
      return null;
    }
    return { given, what: understand(decodeCbor(bytesOf(field("parameters")))) };
  } catch {
    return null;
  }
}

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
  "instance.not_set_up.explanation": "Vilicus has no administrator yet. The person who installed it has to finish the setup: on the server, “sudo vilicus status” says how.",
  "setup.code_needed": "Set up Vilicus",
  "setup.code_needed.explanation": "Vilicus is installed and nobody administers it yet. A code that only the server shows proves that it is yours. If you did not install Vilicus, close this page.",
  "setup.step.command": "In a terminal on the server, run this command:",
  "setup.command.status": "sudo vilicus status",
  "setup.command.token": "sudo vilicus bootstrap token",
  "setup.command.restart": "sudo vilicus bootstrap restart",
  "setup.command.certificate": "sudo install -D -m u=rw,go= fullchain.pem /etc/credstore/vilicus.tls-certificate",
  "setup.command.key": "sudo install -D -m u=rw,go= privkey.pem /etc/credstore/vilicus.tls-key",
  "setup.command.gateway": "sudo systemctl reload-or-restart vilicus-gateway",
  "setup.step.fingerprint": "It shows a SHA-256 fingerprint. The certificate of this page has to have the same one. If they differ, stop here: this page is not your server’s.",
  "setup.fingerprint.how": "How do I find it?",
  "setup.fingerprint.where": "The warning beside the address of this page leads to its certificate, and the fingerprints are among its details.",
  "setup.fingerprint.compare": "Compare all of it. Colons and capitals do not matter.",
  "setup.fingerprint.chrome": "Chrome shows two, in small letters and without colons. Take the one of the certificate, not of the public key.",
  "setup.fingerprint.firefox": "Firefox cuts it short: click it to see all of it.",
  "setup.step.code": "It shows a setup code. Type it below.",
  "setup.code": "Setup code",
  "setup.code.hint": "Capitals, spaces and hyphens do not matter. The code works once, and the server says for how long.",
  "setup.open_it": "Start the setup",
  "setup.trying": "Checking the code.",
  "setup.code_in_doubt": "Vilicus did not answer. Try again. If it then says that the code was already used, ask the server for a new one: sudo vilicus bootstrap token",
  "setup.hand": "Have these at hand",
  "setup.hand.name": "A name for Vilicus, such as home.example.org, and a certificate for it. The next page says where to get them.",
  "setup.hand.device": "The device you will administer Vilicus with, with a screen lock or a security key.",
  "setup.hand.phone": "A phone with an app that shows notifications, or a notification server of your own. Vilicus needs a way to alert you when no page is open.",
  "setup.hand.paper": "Pen and paper for two codes that are shown once.",
  "setup.proxy_silent": "Your reverse proxy does not say where a visitor comes from, so Vilicus cannot turn away those from the internet. Keep the proxy closed to the internet until Vilicus has its administrator.",
  "setup.admin_needed": "Create your passkey",
  "setup.admin_needed.explanation": "You become the administrator with it. This browser alone can go on with the setup. Your device now makes a passkey, which you sign in with from now on. There is no password.",
  "setup.swap_accepted": "This host has swap that is not encrypted, or not known to be. Somebody accepted at the server that Vilicus starts with it, so keys and open data can end up readable on its disk. At the server, “sudo vilicus status” says what was accepted.",
  "setup.admin.before": "Before you go on",
  "setup.admin.browser": "Use the browser you will administer Vilicus with, and no private window. Vilicus will know this browser, and no other yet.",
  "setup.admin.device": "Your device asks for your fingerprint, your face or its PIN.",
  "setup.admin.server": "Stay near the server, or connected to it. The next step is there, and until it is done nothing replaces a lost passkey.",
  "setup.admin.make": "Create my passkey",
  "setup.admin.not_given": "Your device made no passkey. You cancelled, it took too long, or this device cannot keep one. Try again, or with a security key.",
  "setup.admin.no_storage": "This browser keeps nothing for Vilicus, so you could not sign in with it. Leave the private window, or allow this site to keep data, then reload this page.",
  "setup.admin.in_doubt": "Vilicus did not answer, and may have stored nothing. Reload this page. If it offers to create the passkey again, do so, and delete the first one from your device.",
  "setup.admin_made": "Go to the server now",
  "setup.admin_made.explanation": "Vilicus has its administrator. Nothing replaces a lost passkey before the next step is done.",
  "setup.made.sign_in": "The server first has you check your passkey in a private window. Close every tab of Vilicus here, this one too. At the end, it has you sign in with this browser: open the address of Vilicus in a new tab, and reload it there with the browser’s own button, with the Shift key held if you have one. That gets rid of an old page your browser may have kept.",
  "setup.made.refused": "Vilicus does not accept your passkey",
  "setup.made.refused.explanation": "This instance has one administrator, and the server did not confirm yet who that is. If you made this passkey, somebody else may have put theirs in its place: do not go on with this setup. On the server, “sudo vilicus status” says what to do.",
  "setup.server": "Go on at the server",
  "setup.server.explanation": "One step is left at the server, and it comes before all others. It checks that you are the administrator, and gives you the admin recovery code: without it, nothing replaces a lost passkey.",
  "setup.signed_in.explanation": "The server only waits for you to sign in here, and you just did. Go on with the command there. If it does not run any more, run it again: it asks for nothing else.",
  "setup.number": "Type this number at the server",
  "setup.number.explanation": "The command that runs at the server asks for the number this page shows. Then it shows you the admin recovery code.",
  "setup.number.words": "{number:text}",
  "setup.number.not_asked": "If the server does not ask for a number, or refuses this one, do not go on: run the command again there. Give this number to nobody.",
  "setup.destination": "Choose where Vilicus alerts you",
  "setup.destination.explanation": "The admin recovery code is good. Vilicus now needs a way to alert you when no page is open, for example before its certificate ends.",
  "alerts.app": "Get the alerts on your phone",
  "alerts.app.install": "Install the app ntfy on your phone. It is free, and it is in the app stores.",
  "alerts.app.subscribe": "In the app, add a subscription to this topic:",
  "alerts.app.subscribe.own": "In the app, add a subscription to this topic, and choose your own server there:",
  "alerts.app.allow": "Let the app show notifications when the phone asks.",
  "alerts.topic": "Topic",
  "alerts.topic.words": "{topic:text}",
  "alerts.topic.secret": "Vilicus made this topic up for you. Keep it to yourself: whoever knows it sees when Vilicus alerts you. The notifications do not say what about.",
  "alerts.server": "Which server carries the notifications?",
  "alerts.server.explanation": "It carries them from Vilicus to your phone. It sees when Vilicus alerts you, and not what about.",
  "alerts.server.app": "ntfy.sh, the server of the app",
  "alerts.server.app.explanation": "A server on the internet: it also learns the address of your internet connection. Nothing to install at home.",
  "alerts.server.home": "A server of my own, at home",
  "alerts.server.own": "A server of my own, on the internet",
  "alerts.server.own.explanation": "A server of your own is the better choice if you have one. It has to understand what ntfy understands, over HTTPS with TLS 1.3.",
  "alerts.host": "Name of the server",
  "alerts.token": "Access token, if the server asks for one",
  "alerts.home": "Name your server first",
  "alerts.home.explanation": "Vilicus reaches nothing on your own network but the servers you name. If you did it already, go on.",
  "alerts.home.name": "Name a server on my network",
  "alerts.send": "Send a test",
  "alerts.trying": "One moment. This can take half a minute.",
  "alerts.sent_in_doubt": "Vilicus did not answer. If the notification arrives, go on here. Otherwise go back and send another test.",
  "alerts.arrived": "What does the notification show?",
  "alerts.arrived.explanation": "A test is on its way to your phone. It ends with 8 letters and digits in brackets. They are good for 10 minutes.",
  "alerts.reference": "The 8 letters and digits",
  "alerts.check": "Check",
  "alerts.nothing": "Nothing arrived?",
  "alerts.nothing.explanation": "Compare the topic in the app with the one of Vilicus, letter by letter. Look whether the phone lets the app show notifications. Then send another test.",
  "alerts.nothing.back": "Go back and send another",
  "alerts.kept_in_doubt": "Vilicus did not answer. Reload this page: it says whether this step is done.",
  "alerts.changed_in_doubt": "Vilicus did not answer. Go back to your account: it says since when alerts go where they go.",
  "alerts.back": "Go back",
  "alerts.confirm": "Vilicus sends a test there. Once it has arrived, alerts for you go there, and no longer to the place before.",
  "alerts.confirm.token": "With the access token you typed.",
  "alerts.lost_phone": "If you lost the phone that gets your alerts, choose another place for them.",
  "alerts.change": "Change where Vilicus alerts you",
  "alerts.change.explanation": "Alerts go where they went until now, until the test has arrived at the new place.",
  "alerts.keep": "Change nothing",
  "setup.destination_again": "Do your alerts still reach you?",
  "setup.destination_again.explanation": "You came back with the admin recovery code. Vilicus still alerts you where it did before, perhaps on a phone you lost. Check that place, or choose another one. You can use everything else meanwhile.",
  "setup.destination_again.else": "Or first",
  "alerts.there": "The place where your alerts go now",
  "alerts.there.explanation": "Vilicus sends a test there. If it reaches you, type what it shows.",
  "alerts.there.send": "Send a test there",
  "alerts.there.other": "Choose another place",
  "alerts.there.nothing": "The phone may be lost, or its push server may be away. Go back to try again, or to choose another place. You can also do this later: Vilicus keeps trying to alert you at the place there is.",
  "setup.secret": "Write down the backup secret",
  "setup.secret.explanation": "Backups of Vilicus are encrypted. This secret alone opens them if the server is lost, so it has to be somewhere else than on the server.",
  "setup.secret.paper": "Have pen and paper ready. Vilicus shows the secret once, and asks for parts of it afterwards.",
  "setup.secret.what_for": "Nobody can give it back to you. Without it, no backup can be restored.",
  "setup.secret.not_admin_code": "It is another code than the one the server showed you. Write on the paper which is which.",
  "setup.secret.show": "Show the backup secret",
  "setup.secret.write": "Backup secret",
  "setup.secret.words": "{secret:text}",
  "setup.secret.once": "Write all of it down. Do not take a photo and do not save it on this device. If you leave this page now, Vilicus makes another secret, and this one is good for nothing.",
  "setup.secret.written": "I wrote it down",
  "setup.secret.type": "Type these groups from your paper",
  "setup.secret.group": "Group {group:number}",
  "setup.secret.confirm": "Check",
  "setup.secret.see_again": "Show the secret again",
  "setup.secret.trying": "One moment. This can take a few seconds.",
  "setup.secret.in_doubt": "Vilicus did not answer. Reload this page. If it offers to show a backup secret again, the one on your paper is good for nothing: start again with a new one.",
  "setup.finished": "Vilicus is set up",
  "setup.finished.explanation": "The administrator, the alerts and the backup secret are ready. Next comes the first member of the household.",
  "setup.second_passkey": "You have one passkey. If you lose it, the admin recovery code is the only way back. A second passkey on another device would be a safer one. You can add it under “Your account”.",
  "recovery.title": "Come back as the administrator",
  "recovery.explanation": "This page is for the administrator of Vilicus who lost their passkey. If that is not you, close it.",
  "recovery.code_never_here": "Never type the admin recovery code on this page. It is typed at the server only.",
  "recovery.command": "sudo vilicus admin recover",
  "recovery.step.code": "There, type the admin recovery code from your paper.",
  "recovery.step.token": "The server then shows an admin token. Type that token here.",
  "recovery.token": "Admin token",
  "recovery.token.hint": "It has groups of four characters. Capitals, spaces and hyphens do not matter. It works once, and the server says for how long. If you already typed it in this browser, type it again.",
  "recovery.token.give": "Go on",
  "recovery.token.trying": "Checking the token.",
  "recovery.token.is_code": "That looks like the admin recovery code. It was not sent. Type it at the server only, which then gives you a token for this page.",
  "recovery.token.mistyped": "This is not an admin token: a character is wrong, missing or too many. Compare it with the one the server shows.",
  "recovery.token.refused": "This is not a token Vilicus is waiting for. On the server, “sudo vilicus admin recover” gives you one.",
  "recovery.token.expired": "This token no longer works. On the server, “sudo vilicus admin recover” gives you a new one.",
  "recovery.token.used": "This token was already used, and each works only once. On the server, “sudo vilicus admin recover” gives you a new one. If somebody else used this one, that also shuts them out.",
  "recovery.too_many_tries": "Too many tries came from the address of this device. Wait half a minute, then try again. The token stays good meanwhile.",
  "recovery.ended": "This browser can no longer make the passkey: it waited too long, or a new token was made. On the server, “sudo vilicus admin recover” gives you a new token.",
  "recovery.in_doubt": "Vilicus did not answer. Try again.",
  "recovery.passkey.in_doubt": "Vilicus did not answer, so it is not known yet whether your new passkey is stored. Try again: Vilicus then looks at this same passkey, and you make no other.",
  "recovery.passkey.not_known": "It is not known whether your new passkey is stored. On the server, “sudo vilicus status” says whether the administrator came back. In both cases go on with “sudo vilicus admin recover” there, with the same code: it gives you a new token.",
  "recovery.passkey": "Create your new passkey",
  "recovery.passkey.former": "Once it is stored, all your former passkeys stop working, and you are signed out everywhere. The adults of the household are told. A device that still has a former one may offer you both: take the newer, and delete the older.",
  "recovery.passkey.browser": "Use the browser you will administer Vilicus with, and no private window.",
  "recovery.made.explanation": "Your new passkey is stored, and the former ones no longer work. You can do nothing else in Vilicus until the server has checked that it is you. Your admin recovery code still works until the server gives you the next one.",
  "recovery.server.explanation": "One step is left at the server, and it comes before all others. It checks that it is you, and gives you the next admin recovery code. The one you have works until then. If somebody else may have read it, do this at once.",
  "check.title": "Check your passkey",
  "check.explanation": "This page is for the command “sudo vilicus bootstrap finish”, while it runs at the server. Open it in a private window, and use the passkey you created for Vilicus. You do not sign in here.",
  "check.use": "Use my passkey",
  "check.number": "This passkey is the administrator’s. Type this number at the server now:",
  "check.number.for_whom": "Give it to nobody. Then close this window.",
  "check.known_browser": "This browser already knows Vilicus, so the check would prove nothing. Close every private window, open a new one, and go to this address there.",
  "check.not_given": "This window gave no passkey. You cancelled, it took too long, or it does not have your passkey. Try again, or on a device that has it.",
  "check.refused": "This is not the administrator’s passkey. If it is the one you created for this Vilicus, somebody else may have put theirs in its place: do not go on. If you took another one by mistake, use the right one here.",
  "replace.open": "Replace the admin recovery code",
  "replace.title": "Replace the admin recovery code",
  "replace.explanation": "Do this if its paper is lost, or if somebody else may have read it.",
  "replace.works_until": "The code there is works until the server has made the next one. Finish at the server right after this.",
  "replace.server": "You need a terminal at the server, and pen and paper.",
  "replace.hand": "Your passkey confirms it, and the adults of the household are told.",
  "replace.ask": "Ask for a new code",
  "replace.keep": "Keep the code",
  "replace.confirm": "The server makes another admin recovery code, and the one there is then stops working.",
  "setup.command.finish": "sudo vilicus bootstrap finish",
  "setup.name_needed": "Name Vilicus",
  "setup.name_needed.explanation": "This browser alone can now set up Vilicus. The household will open Vilicus at a name, with a certificate that browsers accept. An address in numbers is not enough: passkeys need a name.",
  "setup.name": "Name of this Vilicus",
  "setup.name.hint": "A whole name, such as home.example.org, without a port.",
  "setup.name.understood": "Vilicus will be at https://{host:text}",
  "setup.names.which": "Which name can I use?",
  "setup.names.dns": "A free name from a dynamic DNS service",
  "setup.names.dns.explanation": "The service gives you a name below its own. A program on the server gets the certificate and renews it through the DNS (DNS-01), so nothing has to be open to the internet.",
  "setup.names.private": "A name of your private network",
  "setup.names.private.explanation": "An overlay network, such as Tailscale, can give the server a name and its certificate. Each device of the household then has to join that network.",
  "setup.names.private.android": "Android has room for one VPN at a time. The app of that network and the tunnel of Vilicus cannot run together.",
  "setup.names.private.listen": "This version of Vilicus does not answer yet on the addresses of such a network that begin with 100.64 to 100.127. A later one will, once you name the interface with “vilicus instance listen”.",
  "setup.names.authority": "A name of your own, with your own authority",
  "setup.names.authority.explanation": "You make the certificate yourself, for a name that the DNS of your home knows. You then have to install your authority on every phone and every computer of the household.",
  "setup.source": "Where does the certificate come from?",
  "setup.source.files": "From files on the server",
  "setup.source.files.explanation": "You put the certificate and its key on the server. No key goes through this page.",
  "setup.source.proxy": "From a reverse proxy",
  "setup.source.proxy.explanation": "Your proxy has the certificate. You watch yourself that it does not expire: Vilicus does not see it. The encryption that also resists a future quantum computer ends at the proxy, if the proxy offers it at all.",
  "setup.name.before": "Before you take this name",
  "setup.name.keep": "Choose one you will keep. Passkeys belong to a name: with another one, everybody would have to register theirs again.",
  "setup.name.https": "Once the setup is finished, browsers open this name over HTTPS alone, on every port, for a year after each visit.",
  "setup.name.others": "So it has to be the name of Vilicus alone. Another service there could no longer be opened over plain HTTP. One over HTTPS, on another port, would be sent the sessions of Vilicus.",
  "setup.name.expiry": "If the certificate expires or is lost, browsers keep the household out until there is a new one, and offer no way around it.",
  "setup.name.use": "Use this name",
  "setup.name.another": "Choose another name",
  "setup.name_in_doubt": "Vilicus did not answer, and may have done it all the same. Reload this page. If it is gone, open Vilicus at its name.",
  "setup.name_chosen": "Check the name",
  "setup.name_chosen.explanation": "Vilicus takes this name once this browser has reached it there. Until then you can choose another.",
  "setup.certificate": "The certificate",
  "setup.files.explanation": "On the server, in the folder that has the two files:",
  "setup.files.certificate": "Copy the certificate. Its file also needs those that lead to its authority.",
  "setup.files.key": "Copy its key.",
  "setup.files.restart": "Have Vilicus read them.",
  "setup.files.renewal": "Have the program that renews the certificate do these three steps each time.",
  "setup.proxy.ports": "The proxy serves the name on ports 443 and 8443, and passes each on to its own port of Vilicus.",
  "setup.proxy.host": "It leaves the Host header as the browser sent it, with its port.",
  "setup.proxy.closed": "It stays closed to the internet until the setup is finished.",
  "setup.proxy.guide": "The README of the package, in /usr/share/doc/vilicus, has the settings of Vilicus and of the proxy.",
  "setup.finding.behind_proxy": "Vilicus waits for your proxy, and does not see its certificate.",
  "setup.finding.ready": "Vilicus has a certificate for this name, valid until {until:instant}.",
  "setup.finding.own_authority": "Its authority is not vouched for by anybody else. That is fine for one of your own: a device accepts it once you have installed the authority there.",
  "setup.finding.missing": "Vilicus has no certificate yet.",
  "setup.finding.incomplete": "One of the two files is missing: Vilicus needs the certificate and its key.",
  "setup.finding.unreadable": "Vilicus cannot read these files as a certificate and its key, in the PEM format.",
  "setup.finding.other_key": "The key does not belong to this certificate.",
  "setup.finding.other_name": "The certificate is for another name.",
  "setup.finding.expired": "The certificate has expired.",
  "setup.finding.not_yet_valid": "The certificate is not valid yet. Check the clock of the server too.",
  "setup.finding.chain_incomplete": "The file has the certificate alone. It also needs the one of the authority that gave it, often in a file called fullchain.pem.",
  "setup.finding.refused": "Vilicus cannot use this certificate. On the server, “journalctl -u vilicus-gateway” says why.",
  "setup.check": "The check",
  "setup.check.explanation": "This browser now goes to Vilicus at its name. It gets there only if the name leads to the server and it accepts the certificate.",
  "setup.check.proxy": "Behind a proxy, this checks the certificate of the proxy, and not the way between the proxy and Vilicus.",
  "setup.check.browser": "Use a browser in which you never accepted a warning for this name: it would accept a wrong certificate too.",
  "setup.check.device": "Open https://{host:text} on a second device as well. For now it shows an error of Vilicus, and that is right. A warning about the certificate is not.",
  "setup.check.run": "Check and take this name",
  "setup.checking": "Going to Vilicus at its name.",
  "setup.check.not_yet": "Vilicus is not ready for this name yet. Look at what it says about the certificate, then try again.",
  "setup.not_reached": "This browser did not reach Vilicus at its name. Open the address in a new tab to see why. If it warns you, the certificate is not one it accepts. If it finds nothing, the name does not lead to the server.",
  "setup.address": "https://{host:text}",
  "setup.too_many_tries.at_name": "Too many tries were made on this page. If your reverse proxy is open to the internet, close it until the setup is finished. Then wait half a minute, and try again.",
  "setup.named": "Vilicus has its name",
  "setup.named.explanation": "The setup goes on there, and this page is no longer needed. Its temporary certificate is gone.",
  "setup.moved.code": "On the server, make a new setup code:",
  "setup.moved.open": "Then open Vilicus at its name and type the code there:",
  "setup.moved.devices": "If a device of the household warns you about the certificate there, do not go on past the warning.",
  "setup.moved.lost": "If no browser opens that page any more, this command lets you begin again with another name:",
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
  "passkey.name.administration": "Administration ({host:text})",
  "passkey.name.member": "Member - {name:text} ({host:text})",
  "passkey.of_administration": "The passkey you chose is the one for the administration. Yours as a member begins with “Member”. Try again with that one.",
  "passkey.of_member": "The passkey you chose is yours as a member. The one for the administration begins with “Administration”. Try again with that one.",
  "sign_in.two": "You have two passkeys here. The one that begins with “Member” and your name is yours in the household. The one that begins with “Administration” only administers Vilicus.",
  "action.administer": "Administer Vilicus",
  "notice.one_passkey": "You have only one passkey",
  "notice.one_passkey.why": "If you lose it, or if Vilicus refuses it because it has changed, you cannot sign in any more, and this version of Vilicus cannot let you in again yet. With a second one on another device you go on.",
  "notice.one_passkey.why.administrator": "If you lose it, or if Vilicus refuses it because it has changed, you cannot sign in any more without the server and the code on your paper. With a second one on another device you go on.",
  "notice.one_passkey.go": "Add a second passkey",
  "notice.no_destination": "Alerts do not reach you",
  "notice.no_destination.why": "For more than a day, Vilicus has had no place where it can alert you when no page is open. If somebody else used your account, you would not learn of it.",
  "notice.no_destination.go": "Choose where Vilicus alerts you",
  "profile.title": "Your account",
  "profile.trying": "One moment.",
  "profile.back": "Back to your account",
  "profile.passkeys": "Your passkeys",
  "profile.passkey.since": "Passkey added on {when:instant}",
  "profile.passkey.synced": "The service that keeps it for you may copy it to your other devices.",
  "profile.passkey.bound": "It stays on the device or the security key it was made on.",
  "profile.passkey.used": "Last used to sign in on {when:instant}",
  "profile.passkey.unused": "Not used to sign in yet",
  "profile.passkey.remove": "Remove this passkey",
  "profile.add": "Add a passkey",
  "profile.add.how": "Your browser asks where the new one is to be kept: choose another device or a security key. Then you confirm it with a passkey that you have already.",
  "profile.add.held": "The device you chose has a passkey of yours already. Choose another one.",
  "profile.add.confirm": "If you confirm, whoever has the new passkey signs in as you.",
  "profile.add.confirm.with": "Use a passkey that you had before, not the new one. If you do not confirm, the new one opens nothing, and you can delete it from your device.",
  "profile.add.done": "You can sign in with the new passkey now.",
  "profile.add.not_done": "The new passkey opens nothing: delete it from the device it is on.",
  "profile.add.in_doubt": "Go back to your account: if the new passkey is in the list, it is good. If not, it opens nothing: delete it from the device it is on.",
  "profile.remove.confirm": "If you confirm, this passkey no longer signs you in:",
  "profile.remove.confirm.sessions": "You are then signed out everywhere else. What is unlocked stays unlocked until its time is over.",
  "profile.remove.confirm.with": "Confirm with a passkey that you keep, not with this one: it shows that you still have it.",
  "profile.remove.done": "It opens nothing any more: delete it from your device too.",
  "profile.remove.not_done": "This passkey is still good. Do not delete it from your device.",
  "profile.remove.in_doubt": "Do not delete it from your device yet. Go back to your account: as long as it is in the list, it is good.",
  "profile.devices": {
    by: "devices",
    cases: {
      one: "{devices:number} browser is paired with your account.",
      other: "{devices:number} browsers are paired with your account."
    }
  },
  "profile.passphrase": "It unlocks your data. If somebody may know it, change it now.",
  "profile.passphrase.locked": "To change it, unlock your data first, on the home page.",
  "profile.passphrase.not_admitted": "You cannot change it yet. It will be possible once you have what the household shares: “Adults who were added” says how far that is.",
  "profile.passphrase.not_admitted.meanwhile": "If you fear that somebody knows it, have another adult suspend your account on the server. Then nobody can sign in as you, and neither can you. Your data stays. This version of Vilicus cannot end a suspension yet.",
  "profile.destination": "Your alerts",
  "profile.destination.none": "There is no place where Vilicus can alert you.",
  "profile.destination.server": "Vilicus alerts you through this server:",
  "profile.destination.failing": "The last alert did not arrive there.",
  "profile.destination.since": "Since {when:instant}",
  "profile.destination.changed": "Alerts go where the test arrived from now on. If that is another place than before, one last alert goes to the one before.",
  "profile.language.everywhere": "It changes on all your devices, and for the alerts too.",
  "passphrase.title": "Change your passphrase",
  "passphrase.known": "Could somebody else know the one you have now?",
  "passphrase.known.no": "No, I just want another one",
  "passphrase.known.yes": "Yes, or I am not sure",
  "passphrase.known.choose": "Say first whether somebody else could know it.",
  "passphrase.keys.why": "Another passphrase alone is not enough then: Vilicus changes your key too.",
  "passphrase.keys.paper": "You get a new recovery secret. Have pen and paper ready.",
  "passphrase.keys.locks": "Your data is locked, and you are signed out everywhere else. You unlock it with the new passphrase.",
  "passphrase.keys.copies": "Whoever has a copy of the server from before still opens what was in it, with the passphrase of that time.",
  "passphrase.current": "The passphrase you have now",
  "passphrase.next": "The new one",
  "passphrase.chosen": "New passphrase",
  "passphrase.paper": "Write down your new recovery secret",
  "passphrase.paper.why": "It takes the place of the one on your paper. Nothing has changed yet.",
  "passphrase.paper.former": "Keep the paper from before until this page says that the change is done. Then it opens nothing any more, and you destroy it.",
  "passphrase.paper.once": "Write all of it down by hand. Do not take a photo, do not print it and do not save it on this device. If you leave this page now, nothing changes, and this secret is good for nothing.",
  "passphrase.confirm": "If you confirm, the new passphrase unlocks your data, and the one from before no longer does.",
  "passphrase.confirm.keys": "Your key changes too: then the paper you just wrote is the good one, and the one from before opens nothing. Keep both until this page says that it is done.",
  "passphrase.confirm.locks": "Your data is then locked, and you are signed out everywhere else.",
  "passphrase.done": "Use the new passphrase from now on.",
  "passphrase.done.keys": "The new paper is the good one. Destroy the one from before: it opens nothing any more. Your data is locked: unlock it on the home page, with the new passphrase.",
  "passphrase.not_done": "Your passphrase is still the one from before.",
  "passphrase.not_done.keys": "This change was not made. Cross out the paper you wrote for it: it opens nothing. Keep the one you had. If your data is locked now, unlock it with the passphrase you had. Files that are damaged, or a server without room for a copy of them, can be the reason: another passphrase alone needs no copy.",
  "passphrase.in_doubt": "Lock your data and unlock it: the passphrase that works is the one that counts.",
  "passphrase.in_doubt.keys": "Keep both papers. Lock your data and unlock it: if the new passphrase works, the new paper is the good one. If the one from before works, so does the paper from before.",
  "passphrase.over": "Your data was locked, so the change you began here was not made. If you wrote a new secret down for it, cross that one out. If you changed your passphrase in another window, what that window says counts.",
  "passphrase.paper.over": "The secret you were shown here is good for nothing any more: this took too long, Vilicus was restarted, or you began again in another window. Cross it out. Nothing was changed here. Start again.",
  "passphrase.known.no.keys": "Your key stays the same. So if somebody does have a copy of the server and the passphrase you have now, they can open your data with them, what you add later too.",
  "member.unlocked": "This version of Vilicus has nothing more to show yet.",
  "member.unlocked.until": "Your data is unlocked until {until:instant}. When the server restarts, it locks earlier.",
  "member.no_household": "You have your own data. What the household shares is not open to you yet: the adults have at least a day to refuse you first. “Adults who were added” says how far it is.",
  "member.locked": "Your data is locked",
  "member.locked.explanation": "Your passphrase unlocks it, for as long as you choose. Until then, nobody can read it or change it, and what Vilicus does for you with it waits. Alerts reach you all the same.",
  "unlock.how_long": "Unlocked for",
  "unlock.hours": {
    by: "hours",
    cases: { one: "{hours:number} hour", other: "{hours:number} hours" }
  },
  "unlock.minutes": {
    by: "minutes",
    cases: { one: "{minutes:number} minute", other: "{minutes:number} minutes" }
  },
  "unlock.proposed": "(proposed)",
  "unlock.give": "Unlock",
  "unlock.change": "Set this time from now on",
  "unlock.trying": "One moment: Vilicus checks your passphrase.",
  "unlock.in_doubt": "Vilicus did not answer. Your data may be unlocked all the same: reload this page to see.",
  "unlock.another": "Choose another time",
  "unlock.keep": "Leave it as it is",
  "unlock.sign_out": "When you sign out, your data stays unlocked until its time is over, so that Vilicus can go on working for you. “Lock now” ends that at once, in all your browsers.",
  "window.left.hours": "Your data is unlocked for {hours:number} h {minutes:number} min.",
  "window.left.minutes": "Your data is unlocked for {minutes:number} min.",
  "window.over": "The time is over: your data is being locked.",
  "window.unknown": "Your data may be unlocked. You can lock it without your passkey.",
  "window.locked_here": "You locked your data. Whether you unlocked it in another browser since, this page learns once you show your passkey.",
  "window.lock": "Lock now",
  "window.in_doubt": "Vilicus did not answer. Your data may still be unlocked: try again.",
  "setup.other_household": "The files on the server do not belong together",
  "setup.other_household.explanation": "They have the keys of a household that Vilicus does not know. This happens when only a part of a backup was put back. Nothing was lost, and nobody can be added now. Put back all files of one backup together, then restart Vilicus.",
  "sign_in.unsettled": "A member was being added in this browser, and Vilicus has not said yet that it ended well. If you administer Vilicus, open the administration first: it shows how to go on. If it offers to add the first member again, throw away the paper with the member’s recovery secret and delete the passkey that begins with “Member”: both are good for nothing. If it does not offer that, or if somebody else administers Vilicus, sign in with the other button. If Vilicus refuses your passkey there, nothing was stored, and the same goes for both.",
  "sign_in.unsettled_alone": "Vilicus has not told this browser that adding you as a member ended well. Try to sign in. If Vilicus refuses your passkey, nothing of yours was stored. If somebody at the server is checking this with you, tell them that it was refused. Then throw away the paper with the recovery secret, if you wrote one, and delete the passkey that begins with “Member”: both are good for nothing.",
  "enroll.start": "Add the first member",
  "enroll.not_now": "Not now",
  "enroll.begin": "Add the first member",
  "enroll.begin.explanation": "So far there is an account that administers Vilicus, and nobody who lives with it. If you are both, make an account for yourself now, in this browser.",
  "enroll.name": "The name the others will know you by",
  "enroll.name.hint": "It need not be your real name. Whoever has the server can read it.",
  "enroll.language": "Your language",
  "enroll.language.french": "Français",
  "enroll.language.english": "English",
  "enroll.before": "Before you go on",
  "enroll.before.time": "It takes about ten minutes. Have pen, paper, your phone and a dictionary ready.",
  "enroll.before.ends": {
    by: "idle",
    cases: {
      one: "It ends by itself after {idle:number} minute without a step, and after {whole:number} minutes in all. Then nothing is kept, and you start again.",
      other: "It ends by itself after {idle:number} minutes without a step, and after {whole:number} minutes in all. Then nothing is kept, and you start again."
    }
  },
  "enroll.before.two": "You make a second passkey. It begins with “Member” and this name, the one you have begins with “Administration”.",
  "enroll.before.administration": "The session of the administration ends. You can open it again from the sign-in page.",
  "enroll.ask": "Go on",
  "enroll.confirm.name": "This is the first member of the household:",
  "enroll.confirm.language": "They read Vilicus in this language: {language:text}.",
  "enroll.confirm.for_good": "Once this is finished, there is a household, and that cannot be undone.",
  "enroll.confirm.which": "That is why Vilicus asks for your passkey again: take the one that begins with “Administration”. The new member’s comes right after it.",
  "enroll.confirm.back": "Change the name or the language",
  "enroll.confirmed": "Now the passkey of the new member",
  "enroll.confirmed.explanation": "You confirmed as the administrator. The passkey your browser makes next is a new one: it begins with “Member” and their name, and signs them in.",
  "enroll.make": "Create this member’s passkey",
  "enroll.leave": "Stop adding this member",
  "enroll.leave.explanation": "Nothing is stored before the last step. If you stop, start again the way you began, from the administration or with a new token from the server, and delete the new passkey from your device.",
  "enroll_host.title": "Join the household",
  "enroll_host.explanation": "This page is for the person who joins the household, with a token from the server. If that is not you, close it.",
  "enroll_host.command": "sudo vilicus member add",
  "enroll_host.step.code": "There, an adult of the household types their own passphrase. Is there no member yet? Then the command is “sudo vilicus member enroll-first”, and the admin recovery code is typed there. Neither the passphrase nor the code is ever typed on this page.",
  "enroll_host.step.token": "The server then shows an enrollment token. Type that token here.",
  "enroll_host.token": "Enrollment token",
  "enroll_host.token.mistyped": "This is not an enrollment token: a character is wrong, missing or too many. Compare it with the one the server shows.",
  "enroll_host.token.refused": "This is not a token Vilicus is waiting for. The command on the server gives you one.",
  "enroll_host.token.expired": "This token no longer works. Start the command on the server again: it gives you a new one.",
  "enroll_host.token.used": "This token was already used, and each works only once. End the command on the server and start it again: it gives you a new one. If somebody else used this one, that also shuts them out.",
  "enroll_host.taken": "A member signs in with this browser, and a browser is for one of them. Use another browser or your own device: the token still works.",
  "enroll_host.ended": "This browser can no longer make the passkey: the time is over, its last answer was lost, or it was ended on the server. If you made a passkey that begins with “Member”, delete it. The command on the server gives you a new token.",
  "enroll_host.other_name": "The server has named somebody else since then. The name above is the one that counts now. If it is yours, press the button again. If not, close this page.",
  "enroll_host.not_due": "Vilicus is not waiting for a new member now. On the server, “sudo vilicus status” says how things stand.",
  "enroll_host.passkey": "Create your passkey, {name:text}",
  "enroll_host.passkey.self": "This account becomes yours alone. If the name above is not yours, close this page. Whoever sits at the server gives you the token, and does nothing here for you.",
  "enroll_host.passkey.browser": "Use the browser you will open Vilicus with, and no private window.",
  "enroll_host.passkey.unsettled": "Somebody already began to join in this browser, and Vilicus has not said here that it ended well. If that was not you and they are a member now, stop here and use another browser or your own device: your passkey would take the place of what signs them in here.",
  "enroll_host.time_over": "The time should be over. If this was not finished in another tab, whoever adds you starts again on the server.",
  "enroll_host.make": "Create my passkey",
  "reenroll.title": "Get back in with your passphrase",
  "reenroll.explanation": "This page is for a member of the household who has lost every passkey and still knows their passphrase, with a token from the server. If that is not you, close it.",
  "reenroll.never_first": "This page asks for your passphrase too, but only after the token. If a page asks for it first, close that page.",
  "reenroll.paired_already": "A member signs in with this browser already. If that is you, go on here. If it is somebody else, use another browser or your own device.",
  "reenroll.command": "sudo vilicus member reenroll",
  "reenroll.step.passphrase": "There, type your name and, when it is asked for, your passphrase. Nobody else’s works for you.",
  "reenroll.step.token": "The server then shows a token. Type that token here.",
  "reenroll.token": "Token",
  "reenroll.token.mistyped": "This is not such a token: a character is wrong, missing or too many. Compare it with the one the server shows.",
  "reenroll.token.refused": "This is not a token Vilicus is waiting for. On the server, “sudo vilicus member reenroll” gives you one.",
  "reenroll.token.expired": "This token no longer works. On the server, “sudo vilicus member reenroll” gives you a new one.",
  "reenroll.token.used": "This token was already used, and each works only once. On the server, “sudo vilicus member reenroll” gives you a new one. If somebody else used this one, that also shuts them out.",
  "reenroll.ended": "This does not go on here: the time is over, your passphrase was changed, or it was ended at the server. Nothing of your account was changed here. If you made a new passkey, delete it from your device. “sudo vilicus member reenroll” on the server gives you a new token.",
  "reenroll.time_over": "The time should be over. If this was not finished in another tab, start again on the server.",
  "reenroll.passphrase": "Your passphrase, {name:text}",
  "reenroll.passphrase.explanation": "If the name above is not yours, close this page. Your passphrase shows that it is you who has the token. It unlocks nothing here.",
  "reenroll.passphrase.wrong": "This is not your passphrase. Look at what you type. The next try has to wait: a second at first, and longer each time. After a few wrong ones you start again on the server.",
  "reenroll.passphrase.tries_used": "The passphrase was wrong too often. Nothing of your account was changed. “sudo vilicus member reenroll” on the server gives you a new token.",
  "reenroll.passkey": "Create your new passkey, {name:text}",
  "reenroll.passkey.again": "This browser no longer has the key that goes with the passkey you made. Create another one. Once all is done, delete the one you do not need from your device.",
  "reenroll.passkey.elsewhere": "Your former passkeys and browsers work as before until the last step. There you choose which of them stay.",
  "reenroll.passkey.browser": "Use the browser you will open Vilicus with, and no private window.",
  "reenroll.passkey.make": "Create my new passkey",
  "reenroll.passkey.held": "The device you chose has a passkey of yours that Vilicus knows. If you can still use that one, you need no new one: stop here, and pair this browser with “sudo vilicus device pair” on the server. If not, choose another device or a security key.",
  "reenroll.passkey.other_member": "Another member signs in with this browser, and a browser is for one of them. No passkey was made. Use another browser or your own device: “sudo vilicus member reenroll” on the server gives you a new token.",
  "reenroll.destination": "Where your alerts go",
  "reenroll.destination.explanation": "Vilicus alerts you there when no page is open, also of what you do here. So it makes sure first that a test reaches you.",
  "reenroll.there.nothing": "The phone may be lost, or its push server may be away. Go back to try again, or to choose another place. Without one that reaches you, you cannot finish here.",
  "reenroll.keep": "What stays of what you had",
  "reenroll.keep.explanation": "Tick only what you still have and trust. Everything that you do not tick stops working as you finish.",
  "reenroll.keep.this": "This browser was paired with you before. It gets a new key, and its former one stops working.",
  "reenroll.keep.nothing": "There is nothing left of what you had.",
  "reenroll.keep.sessions": "You are signed out everywhere, also where you keep the passkey or the browser, and your data is locked. Every adult of the household is told.",
  "reenroll.keep.changed": "What you had has changed meanwhile. Look at the list again, and choose once more.",
  "reenroll.trying": "One moment: Vilicus stores this.",
  "reenroll.finish": "Finish",
  "reenroll.done": "Your new passkey is stored",
  "reenroll.done.explanation": "Now look at the server: it has one step left, and nobody signs in here before it says so. Then sign in with your new passkey.",
  "reenroll.done.former": "If your device still offers a passkey that you did not keep, delete it there.",
  "reenroll.done.sign_in": "Go to the sign-in",
  "reenroll.done.not_kept": "The passkey is good, but this browser did not keep its key. At the server, go on and type “no” when it asks whether you are signed in. Then allow this site to store data, and pair this browser there with “sudo vilicus device pair”.",
  "pair.title": "Pair this browser",
  "pair.explanation": "This page is for a member of the household who wants to use Vilicus in this browser too. Somebody has to be at the server for it. If that is not you, close this page.",
  "pair.never_here": "Never type your passphrase on this page. You type it at the server only. This page asks for the code that the server then shows.",
  "pair.keeps": "Use the browser you want to keep, and no private window: a private window forgets its key as you close it.",
  "pair.paired_already": "This browser is paired with a member already. Whoever that is can no longer sign in here if you pair it with somebody else. Two members who share a computer each use a browser profile of their own.",
  "pair.passkey": "Your passkey first",
  "pair.passkey.needed": "A paired browser lets nobody in without a passkey. Make sure that you can use yours here:",
  "pair.passkey.synchronised": "If your passkeys follow you through an account or a password manager, sign in to it on this device first. If that is not possible here, use the phone that has your passkey.",
  "pair.passkey.phone": "If your passkey is on a phone, have that phone with you, also when this is a new phone, and turn Bluetooth on for both. When the browser asks for the passkey, choose to use another phone, and scan the code it shows. If this browser does not offer that, use another browser.",
  "pair.passkey.security_key": "If it is on a security key, have the key with you: you plug it in here, or hold it to the phone.",
  "pair.passkey.elsewhere": "If your only passkey is on another computer and stays there, you cannot sign in here. Stop now. Open Vilicus on that computer first, and add another passkey under “Your account”, on your phone or on a security key.",
  "pair.steps": "Then at the server",
  "pair.command": "sudo vilicus device pair",
  "pair.step.passphrase": "There, type your name and, when it is asked for, your passphrase. Nobody else’s works for you.",
  "pair.step.code": "The server then shows a pairing code for {minutes:number} minutes. Type that code here.",
  "pair.code": "Pairing code",
  "pair.code.hint": "Only the server gives this code. Vilicus sends none in a message, and nobody calls you with one.",
  "pair.code.mistyped": "This is not a pairing code. Compare it with the one the server shows.",
  "pair.code.refused": "Vilicus does not accept this code: it is over, was used, or a digit is wrong. After a few wrong ones the right one is over too. “sudo vilicus device pair” gives a new one.",
  "pair.too_many_tries": "Too many tries came from the address of this device. Wait half a minute, then try again, with a new code if this one is over.",
  "pair.in_doubt": "Vilicus did not answer. Try once more with the same code.",
  "pair.give": "Go on",
  "pair.trying": "Making the key of this browser.",
  "pair.number": "Type this number at the server",
  "pair.number.words": "{number:text}",
  "pair.number.refused": "If the server refuses this number, type “stop” there and begin again with a new code: the last four digits may have been mistyped here. If it refuses the number of a code you typed right, or did not ask for one, do not go on. Somebody may be between this browser and Vilicus.",
  "pair.number.waiting": "Keep this page open. It goes on by itself once the number is typed. Then look at the server: it has one step left.",
  "pair.over": "This browser was not paired: the time was over, the command was stopped, or the number was not the right one. Start again at the server.",
  "pair.not_kept": "Vilicus paired this browser, but the browser did not keep its key, so it is good for nothing. At the server, go on and type “no” when it asks whether you are signed in: that takes this browser back. Allow this site to store data, then start again.",
  "enroll.time_left": {
    by: "minutes",
    cases: {
      one: "There is {minutes:number} minute left for all the steps.",
      other: "There are {minutes:number} minutes left for all the steps."
    }
  },
  "enroll.time_over": "The time should be over. Reload this page: it says how things stand.",
  "enroll.too_late": "The time ran out, and nothing was stored. Whoever adds you starts again on the server.",
  "enroll.elsewhere": "This enrollment does not go on here. Reload this page: it says how things stand.",
  "enroll.in_doubt": "Vilicus did not answer. Reload this page: it says how to go on.",
  "enroll.passphrase": "Choose your passphrase",
  "enroll.passphrase.explanation": "It unlocks your data. Your passkey signs you in, and the passphrase opens what is yours: you need both.",
  "enroll.passphrase.method": "Let chance choose: open a dictionary five times without looking and take a word each time. What you think up yourself is easier to guess than it seems.",
  "enroll.passphrase.own": "Take one that you use nowhere else.",
  "enroll.passphrase.browser": "If the browser offers to remember it, say no: it would lie beside your passkey.",
  "enroll.passphrase.nobody": "Nobody can give it back to you, not even whoever administers Vilicus.",
  "enroll.passphrase.field": "Passphrase",
  "enroll.passphrase.again": "The same again",
  "enroll.passphrase.differ": "The two are not the same. Look at what you typed.",
  "enroll.passphrase.see": "Show what I type",
  "enroll.passphrase.hide": "Hide what I type",
  "enroll.passphrase.give": "Use this passphrase",
  "enroll.secret": "Write down your recovery secret",
  "enroll.secret.explanation": "It opens your data if you forget your passphrase. If you lose both, your data is lost for good.",
  "enroll.papers.new": "This paper",
  "enroll.papers.new.head": "At the top, write:",
  "enroll.papers.new.title": "Vilicus - recovery - {name:text}",
  "enroll.papers.new.opens": "It is yours alone. Whoever has it can open your data and, once you are let in, that of the household: show it to nobody, not even to whoever administers Vilicus.",
  "enroll.papers.new.place": "Keep it at home, where you keep your own papers, and never with the backup secret.",
  "enroll.papers.before": "The papers from the setup",
  "enroll.papers.before.explanation": "If you set Vilicus up, you have two others. Look at the first letter of the code, and write at the top what is missing:",
  "enroll.papers.backup.title": "Vilicus - backups",
  "enroll.papers.backup": "begins with K. It opens the backups if the server is lost. It belongs outside your home.",
  "enroll.papers.admin.title": "Vilicus - administration",
  "enroll.papers.admin": "begins with A. It gives the administration back, and opens nobody’s data. Keep it at home, but not beside the server.",
  "enroll.secret.show": "Show my recovery secret",
  "enroll.secret.once": "Write all of it down by hand. Do not take a photo, do not print it and do not save it on this device. If you leave this page now, Vilicus makes another secret, and this one is good for nothing.",
  "enroll.secret.type": "Type these groups from the paper that begins with R",
  "enroll.secret.in_doubt": "Vilicus did not answer. Reload this page. If it offers to show a recovery secret again, the one on your paper is good for nothing: start again with a new one.",
  "enroll.destination": "Choose where Vilicus alerts you",
  "enroll.destination.explanation": "This is the last step. Vilicus alerts you there as a member, for example when somebody adds a passkey to your account. It stays apart from the alerts of the administration.",
  "alerts.server.offered": "The server that the administration uses",
  "alerts.server.offered.explanation": "It is {host:text}. You subscribe to a topic of your own there.",
  "alerts.home.by_administrator": "Vilicus reaches only servers that the administration has named. If yours is not among them, take another one.",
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
  "device.not_paired.explanation": "Vilicus opens only in a browser that is paired with it. If you have paired one, use it in its usual window, not a private one. If its data was cleared, it has to be paired again. That is done at the server, with the command “sudo vilicus device pair” and the passphrase of the member. Nothing else gives a pairing code.",
  "device.no_storage": "This browser keeps nothing for Vilicus",
  "device.no_storage.explanation": "Vilicus needs to keep a key in this browser. Allow this site to store data in the settings of the browser, then reload the page.",
  "device.busy": "Vilicus is waiting for another tab",
  "device.busy.explanation": "Another tab of Vilicus in this browser is still waiting for an answer. Close the tabs you do not need, then try again.",
  "device.other_session": "Another tab went on",
  "device.other_session.explanation": "Vilicus was used in another tab of this browser meanwhile. Nothing was changed from here. Go on in that tab, or reload this page.",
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
  "members.title": "Members of the household",
  "members.explanation": "You see who is in the household and how each account stands. The administration has no key to their data.",
  "members.none": "There is no member yet.",
  "members.unlocked": "Data unlocked",
  "members.locked": "Data locked",
  "members.active": "Account active",
  "members.waiting": "Added, and not admitted to the household yet",
  "members.suspended": "Account suspended: nobody can sign in with it",
  "devices.title": "Your browsers and devices",
  "devices.explanation": "You can use Vilicus on each of these. Remove one that you do not know, no longer have, or give away.",
  "devices.this": "The browser you are using",
  "devices.paired": "Paired on {when:instant}.",
  "devices.signed_in_at": "Last sign-in on {when:instant}.",
  "devices.unused": "Nobody has signed in on it since it was paired.",
  "devices.signed_in": "Somebody is signed in on it now.",
  "devices.remove": "Remove",
  "devices.confirm": "Remove this one?",
  "devices.confirm.this": "It is the browser you are using. You are signed out at once, and it no longer opens Vilicus. Every adult of the household is told.",
  "devices.confirm.other": "Any session on it ends at once, and it no longer opens Vilicus. Every adult of the household is told.",
  "devices.confirm.again": "To use Vilicus on it again, you have to pair it at the server, with the command “sudo vilicus device pair” and your passphrase.",
  "devices.confirm.last": "It is the only one you have. After that you cannot sign in anywhere, until you pair a browser at the server, with the command “sudo vilicus device pair” and your passphrase.",
  "devices.confirm.stays": "Your passkeys are not removed with it. What is unlocked stays so until its time is over, or until you lock it. Tasks that an assistant is doing for you stop.",
  "devices.confirm.remove": "Remove it",
  "devices.confirm.keep": "Keep it",
  "devices.removed": "It is removed.",
  "devices.gone": "It was removed already.",
  "devices.in_doubt": "Vilicus did not answer. What is no longer in the list is removed.",
  "private.title": "Servers on the household network",
  "private.explanation": "Vilicus reaches nothing on your own network, except the servers you name here. You need this if your notifications go to a server at home.",
  "private.none": "You have named none yet.",
  "private.since": "Named on {when:instant}.",
  "private.host": "Name of the server",
  "private.host.hint": "A name such as push.home.arpa, not an address. Vilicus asks your network where it is.",
  "private.port": "Port",
  "private.port.hint": "443 for most servers. The address of the server says if it is another one.",
  "private.port.is": "Port {port:text}",
  "private.range": "Range of addresses",
  "private.range.hint": "The address of the server and /32, such as 192.168.1.20/32. If that address changes now and then, the smallest range it stays in, such as 192.168.1.0/24. If the name leads anywhere else, Vilicus does not connect.",
  "private.name_it": "Name this server",
  "private.remove": "Remove this server",
  "private.back": "Back to the list",
  "private.confirm.name": "Vilicus will be able to reach this server, at an address of this range and on this port alone. The assistant and the plugins will not.",
  "private.confirm.remove": "Vilicus will no longer reach this server. The notifications that go there no longer arrive, except for those who have a second destination.",
  "private.confirm.replaces": "This server is in your list already. The new range takes the place of the one it has now, for everybody whose notifications go there:",
  "private.confirm.told": "Every adult of the household is told. As long as there is none, only you are, and the first ones learn of it when they join. The audit log keeps it.",
  "stop.open": "Stop all assistants",
  "stop.question": "Stop all assistants and plugins?",
  "stop.what": "They stop at once, for the whole household. What anybody unlocked is locked, and has to be unlocked again. Every adult is told that it was you.",
  "stop.back": "An adult can have them act again, with their passkey. What they were doing is not taken up again. What they already sent or changed stays as it is.",
  "stop.now": "Stop them now",
  "stop.keep": "Do not stop them",
  "stop.title": "All assistants and plugins are stopped",
  "stop.done": "Nothing acts for the household by itself any more, until an adult allows it again. What was unlocked is locked.",
  "stop.asking": "Vilicus is being asked to stop them. It is not done before this page says so.",
  "stop.in_doubt": "Vilicus did not say that it is done. The assistants may still be running: try again. That does no harm, even if they are stopped by now.",
  "stop.at_server": "If that does not help, this command stops them at the server:",
  "stop.command": "sudo vilicus killswitch",
  "stopped.explanation": "Nothing acts for the household by itself, until an adult allows it again.",
  "stopped.since": "They were stopped on {when:instant}.",
  "stopped.people": "You can go on using Vilicus yourself.",
  "stopped.not_kept": "The server does not say that it stored it. If it did not, nobody was told, and the assistants may act again once Vilicus is started again. Try once more, it does no harm:",
  "stopped.again": "Stop them once more",
  "stopped.before": "Before you allow it again, find out why they were stopped.",
  "stopped.who": "The alert says who did it.",
  "stopped.resume": "Let them act again",
  "stopped.not_yours": "An adult of the household can have them act again, on their own device.",
  "stopped.not_yours.admin": "You cannot have them act again, neither here nor at the server. An adult of the household does it on their own device.",
  "stopped.confirm": "If you confirm, the assistants and the plugins of the whole household may act again.",
  "stopped.confirm.anew": "What they were doing will not be taken up again. Each begins anew when it is next needed.",
  "stopped.confirm.told": "Every adult will be told that it was you. The audit log keeps it.",
  "stopped.resumed": "The assistants and the plugins may act again. Every adult is told that it was you.",
  "stopped.still": "All assistants and plugins are still stopped.",
  "stopped.in_doubt": "Go back: this page then says whether they are stopped.",
  "clock.title": "The clock of the server has to be checked",
  "clock.cause.clock_jump": "The clock of the server jumped. It may have been set, by itself or by hand.",
  "clock.cause.clock_jump.ahead": "The clock of the server jumped ahead. The server may have slept in between, or its clock may have been set, by itself or by hand.",
  "clock.cause.clock_behind": "When Vilicus started, the clock of the server was behind the time it had last seen.",
  "clock.cause.delay_disagreement": "The clock of the server and the time that Vilicus counted do not agree.",
  "clock.before": "Before, it showed {when:instant}.",
  "clock.before.last": "Before, Vilicus last saw it show {when:instant}.",
  "clock.after": "Then it showed {when:instant}.",
  "clock.restored": "It has been put back since, within a minute.",
  "clock.not_measured": "How far it moved is not known: Vilicus did not run all of that time.",
  "clock.minutes": {
    by: "minutes",
    cases: {
      one: "That is about {minutes:number} minute.",
      other: "That is about {minutes:number} minutes."
    }
  },
  "clock.hours": {
    by: "hours",
    cases: {
      one: "That is about {hours:number} hour.",
      other: "That is about {hours:number} hours."
    }
  },
  "clock.days": {
    by: "days",
    cases: {
      one: "That is about {days:number} day.",
      other: "That is about {days:number} days."
    }
  },
  "clock.held": "Until an adult has looked at it, these do not go on:",
  "clock.held.none": "No delay waits for it now. One that begins would not end until an adult has looked at the clock.",
  "clock.held.adult_veto": "The time in which the adults can refuse another adult",
  "clock.held.recovery_wait": "The wait before an account is recovered",
  "clock.held.other": "Another delay that protects the household",
  "clock.own": "One of them is for something that you asked for. Every adult will be told that it was you who checked the clock.",
  "clock.now": "The server now has {when:instant}.",
  "clock.here": "This device has {when:instant}.",
  "clock.differ": "The two are more than a minute apart, so one of them is wrong. Do not confirm before you know which.",
  "clock.compare": "Compare the time of the server with a watch or a phone that is right. If it is wrong, have the person who looks after the server set it first.",
  "clock.check": "The time of the server is right",
  "clock.not_yours": "You cannot confirm this yourself. Show it to another adult, or to the person who looks after the server.",
  "clock.not_yours.admin": "You cannot confirm this here. Ask an adult of the household to do it on their own device. Or do it at the server, once its clock is right, with this command:",
  "clock.command": "sudo vilicus clock acknowledge",
  "clock.confirm": "When you were asked, the clock of the server showed {when:instant}. You confirm that this was right.",
  "clock.confirm.goes_on": "The delays then go on. None becomes shorter: each still takes all of its time. If the clock is put right later, you will be asked again.",
  "clock.confirm.own": "One of these delays is for something that you asked for. Every adult is told so.",
  "clock.confirm.told": "Every adult is told that it was you. The audit log keeps it.",
  "additions.title": "Adults who were added",
  "additions.explanation": "An adult who is added gets what the household shares after at least a day, once another adult unlocks. Until then, any adult can refuse them.",
  "additions.none": "Nobody waits.",
  "additions.notice": "Somebody was added as an adult and waits",
  "additions.notice.look": "Look at it, and refuse this person if needed",
  "additions.yours": "You were added to this household, and do not have what it shares yet",
  "additions.by": "Answers for them",
  "additions.by_you": "You answer for them: they were added at the server with your passphrase, or you took them over. If that was not you, take it back now and change your passphrase.",
  "additions.since": "Enrolled on {when:instant}.",
  "additions.delay": "They can be refused at least until {until:instant}.",
  "additions.unreached": "The notifications of an adult do not arrive, so there is more time to refuse: until they do, and as a rule no longer than {until:instant}.",
  "additions.adult_suspended": "An adult is suspended and cannot refuse them, so there is more time: as a rule until {until:instant}, or until that suspension ends.",
  "additions.delay.yours": "An adult can refuse you for a while, as a rule until {until:instant} at the latest. After that you get it once another adult unlocks.",
  "additions.suspended": "They are suspended, and get nothing. If they are not to come back, refuse them: that ends it for good.",
  "additions.orphaned": "Since a suspension no adult answers for them. They get nothing until one takes this over.",
  "additions.orphaned.yours": "No adult answers for you at the moment. Ask one to take your addition over in Vilicus.",
  "additions.unchecked": "The time is over, but nobody confirmed at the server that this is the person who was named. They get nothing before that.",
  "additions.unchecked.yours": "The time is over, but nobody confirmed at the server that it is you. Ask the person who added you.",
  "additions.not_checked": "Nobody confirmed at the server yet that this is the person who was named.",
  "additions.due": "The time is over: they get what the household shares as soon as an adult unlocks, but not while everything is stopped. Until then they can still be refused.",
  "additions.due.yours": "The time is over: you get what the household shares once another adult unlocks, but not while everything is stopped. If your data is unlocked then, lock it and unlock it again.",
  "additions.refuse": "Refuse this person",
  "additions.take_back": "Take back this addition",
  "additions.confirm": "You refuse this person, who was added to the household:",
  "additions.confirm.own": "You take back the addition of this person:",
  "additions.take_over": "Take this over",
  "additions.confirm.over": "You answer for this person from now on:",
  "additions.confirm.over.next": "Every adult has another 24 hours at least to refuse them. After that they get what the household shares, once somebody confirmed at the server who they are and an adult unlocks. Only confirm if you know who they are.",
  "additions.confirm.lost": "They are signed out at once and cannot sign in any more. What they stored since they enrolled is lost for good. They never had anything of the household.",
  "additions.confirm.keys": "Their keys are deleted from the server the next time an adult unlocks.",
  "additions.confirm.told": "Every adult is told that it was you. The audit log keeps it.",
  "additions.refused.done": "They are signed out and cannot sign in any more. They get nothing of the household.",
  "additions.refused.not_done": "They were not refused. Go back and look whether they still wait. If they do not and nobody else refused them, they have what the household shares now: have them suspended at the server with “sudo vilicus member suspend”.",
  "additions.refused.in_doubt": "Nobody can say yet whether they were refused. Go back and look whether they still wait. If they do not, and no alert says that they were refused, they have what the household shares now: have them suspended at the server with “sudo vilicus member suspend”.",
  "additions.taken_over.done": "You answer for them now, and the time to refuse them has begun again.",
  "additions.taken_over.not_done": "You did not take them over. Go back and look how it stands now.",
  "additions.taken_over.in_doubt": "Nobody can say yet whether it was done. Go back and look whether they still wait, and how.",
  "audit.title": "What the audit log says about you",
  "audit.explanation": "Vilicus writes down what is done with it, whether it was done or refused. Here you see what you did, what was done for you or in your name, and what concerns the whole instance. What concerns another member is not shown, nor what others did in the data of the household, nor what Vilicus cannot tie to anybody.",
  "audit.locked": "This is part of your data, which is locked. Unlock it on the home page, then come back.",
  "audit.reading": "Vilicus is reading the audit log.",
  "audit.none": "There is nothing about you in the audit log.",
  "audit.none_yet": "Nothing about you in the part that Vilicus has read. There is an older part.",
  "audit.earlier": "Show what came before",
  "audit.latest": "Read the end of the log again",
  "audit.at": "On {when:instant}",
  "audit.by": "By: {who:text}",
  "audit.by.you": "You",
  "audit.by.at_host": "Somebody at the server, with a passphrase typed as yours",
  "audit.by.itself": "Vilicus itself",
  "audit.by.administrator": "The administrator, at the time",
  "audit.by.somebody_else": "Somebody else with an account",
  "audit.tier.0": "It only reads.",
  "audit.tier.1": "It can be undone.",
  "audit.tier.2": "It cannot be undone, or it reaches somebody outside.",
  "audit.tier.H": "Only a person can do it, never an assistant.",
  "audit.done": "Done",
  "audit.refused": "Refused. Nothing was done. Reason:",
  "audit.failed": "It failed. Reason:",
  "audit.unknown": "Vilicus does not know whether it was done.",
  "audit.action.unknown": "An action with this name:",
  "audit.range": "In this range of addresses:",
  "audit.parameters": "Fingerprint of the details",
  "audit.parameters.explanation": "The log does not say what was typed or chosen. It keeps this fingerprint, which cannot be turned back into the details without a key that only Vilicus has.",
  "audit.head.title": "The fingerprint of the whole log",
  "audit.head.explanation": "Each entry of the log is tied to the one before, and this fingerprint stands for all of them, up to the last. It changes with every new entry, also with those that you are not shown. So noting it down is of no use: a later one is different, and comparing the two proves nothing.",
  "audit.head.information": "It is here for information only. You have nothing to do with it, and this page does not check the log: Vilicus does that by itself, regularly.",
  "audit.sink.title": "A copy elsewhere",
  "audit.sink.absent": "No other server keeps a copy of the end of the log. If somebody who controls this server wrote the log again, it might not be noticed.",
  "audit.sink.not_yet": "Another server is to keep a copy of the end of the log. It has kept nothing yet.",
  "audit.sink.takes": "Another server keeps a copy of the end of the log. It last did so on {when:instant}.",
  "audit.sink.takes_nothing": "Another server is to keep a copy of the end of the log, but it has kept nothing since {when:instant}. The administrator can look at it.",
  "audit.by.Member": "Somebody Vilicus does not know",
  "audit.by.Cli": "A command on the server",
  "audit.by.AiTask": "An assistant",
  "audit.by.Plugin": "A plugin",
  "audit.by.Event": "Vilicus itself",
  "audit.by.Rule": "A rule of the house",
  "audit.by.Display": "A screen of the household",
  "audit.by.Adapter": "A link to a device",
  "audit.by.Playbook": "A prepared procedure",
  "audit.did.member.unlock": "Unlock the data of a member",
  "audit.did.member.unlock_from_host": "Unlock the data of a member at the server",
  "audit.did.member.extend_unlock": "Change until when the data stays unlocked",
  "audit.did.member.extend_unlock_from_host": "Change at the server until when the data stays unlocked",
  "audit.did.member.unlock_at_host": "Ask at the server to unlock the data of a member",
  "audit.did.member.find": "Look for a member by name",
  "audit.did.member.list": "List the members",
  "audit.did.member.may_add_adult": "Ask whether an adult can be added",
  "audit.did.member.add_adult": "Begin to add an adult",
  "audit.did.member.authorize_addition": "Allow an adult to be added",
  "audit.did.member.cancel_addition": "Stop adding an adult",
  "audit.did.member.refuse_addition": "Refuse an adult who was added",
  "audit.did.member.take_over_addition": "Take over the addition of an adult",
  "audit.did.member.admitted": "Get what the household shares",
  "audit.did.member.may_refuse_adult": "Ask who can be refused",
  "audit.did.member.refuse_adult": "Begin to refuse an adult",
  "audit.did.member.authorize_refusal": "Allow an adult to be refused",
  "audit.did.member.sign_added_out": "Sign out the adult who was added",
  "audit.did.member.added_signed_in": "Check that the adult who was added has signed in",
  "audit.did.member.lock": "Lock the data of a member",
  "audit.did.member.suspend": "Suspend a member",
  "audit.did.member.unlock_ended": "Lock the data again, as the time was over or Vilicus had to",
  "audit.did.member.recover": "Get back in with the recovery secret",
  "audit.did.member.login": "Sign in",
  "audit.did.member.logout": "Sign out",
  "audit.did.member.step_up": "Confirm an action with a passkey",
  "audit.did.member.add_passkey": "Add a passkey",
  "audit.did.member.remove_passkey": "Remove a passkey",
  "audit.did.member.change_passphrase": "Change the passphrase",
  "audit.did.member.destination": "Set where a member is alerted",
  "audit.did.member.change_destination": "Ask to change where a member is alerted",
  "audit.did.member.use_session": "Use a session",
  "audit.did.member.prove_session": "Show with a passkey who is there",
  "audit.did.member.enroll": "Add a member",
  "audit.did.member.enroll_from_host": "Add the first member from the server",
  "audit.did.member.may_enroll_first": "Ask whether the first member can be added",
  "audit.did.member.enroll_first": "Have the first member added",
  "audit.did.member.sign_first_out": "Sign the first member out",
  "audit.did.member.first_signed_in": "Ask whether the first member has signed in",
  "audit.did.member.open_enrollment": "Begin to add a member",
  "audit.did.member.add_device": "Add a browser or a device",
  "audit.did.member.open_pairing": "Bring a pairing code in a browser",
  "audit.did.member.add_device_from_host": "Pair a browser from the server",
  "audit.did.member.remove_device": "Remove a browser or a device",
  "audit.did.member.authorize_reenrollment": "Ask at the server for a token to get back in",
  "audit.did.member.open_reenrollment": "Bring the token to get back in",
  "audit.did.member.reenroll": "Get back in with a new passkey",
  "audit.did.member.begin_reenrollment": "Give a token to a member who lost every passkey",
  "audit.did.member.reenrollment": "Look how far a member is who gets back in",
  "audit.did.member.end_reenrollment": "End the return of a member",
  "audit.did.device.pair": "Ask at the server for a code to pair a browser",
  "audit.did.device.confirm_pairing": "Pair the browser that brought the code",
  "audit.did.device.end_pairing": "End the pairing of a browser",
  "audit.did.device.to_check": "Look for a paired browser that is not checked yet",
  "audit.did.device.sign_paired_out": "Sign out the browser that was paired",
  "audit.did.device.paired_signed_in": "Check that the member has signed in on the paired browser",
  "audit.did.device.remove_paired": "Remove the browser that was paired",
  "audit.did.bootstrap.open": "Open the setup with the setup code",
  "audit.did.bootstrap.name": "Choose a name for the instance",
  "audit.did.bootstrap.token": "Make a setup code",
  "audit.did.bootstrap.restart": "Start the setup again",
  "audit.did.bootstrap.finish": "Finish the setup at the server",
  "audit.did.administrator.create": "Make the administrator",
  "audit.did.administrator.open_recovery": "Open the way back of the administrator",
  "audit.did.administrator.recover": "Ask for the way back of the administrator",
  "audit.did.administrator.recovered": "The administrator came back",
  "audit.did.administrator.check_passkey": "Check the passkey of the administrator",
  "audit.did.administrator.code": "Show the recovery code of the administrator",
  "audit.did.administrator.code_kept": "Check that the recovery code was copied",
  "audit.did.administrator.pass_over_check": "Go on although the passkey could not be checked",
  "audit.did.administrator.check_refused": "Say that the passkey is not that of the administrator",
  "audit.did.administrator.signed_in": "Ask whether the administrator has signed in",
  "audit.did.administrator.pass_over_sign_in": "Go on although the administrator could not sign in",
  "audit.did.administrator.destination": "Set where the administrator is alerted",
  "audit.did.administrator.change_destination": "Change where the administrator is alerted",
  "audit.did.administrator.replace_code": "Replace the recovery code of the administrator",
  "audit.did.administrator.enroll_member": "Allow a new member",
  "audit.did.backup.secret": "Make the backup secret",
  "audit.did.instance.create": "Create the instance",
  "audit.did.instance.name": "Give the instance its name",
  "audit.did.instance.status": "Ask how Vilicus is doing",
  "audit.did.instance.set_audit_sink": "Set the remote audit sink",
  "audit.did.instance.remove_audit_sink": "Remove the remote audit sink",
  "audit.did.instance.name_private_destination": "Name a server at home that Vilicus may reach",
  "audit.did.instance.remove_private_destination": "Remove a server at home from the list",
  "audit.did.instance.listen": "Change where Vilicus can be reached",
  "audit.did.host.acknowledge_swap": "Accept swap that is not encrypted",
  "audit.did.clock.acknowledge_jump": "Confirm the time of the server",
  "audit.did.clock.acknowledge": "Confirm the time from the server",
  "audit.did.kill_switch.trigger": "Stop all assistants and plugins",
  "audit.did.kill_switch.resume": "Let the assistants and plugins act again",
  "audit.did.clock.state": "Ask how the clock is doing",
  "audit.did.audit.verify": "Check the audit log",
  "audit.did.audit.loss": "Ask whether the audit log lost entries",
  "audit.did.audit.acknowledge": "Take note of a loss in the audit log",
  "audit.did.audit.open_sink_records": "Read the copy of the audit sink",
  "audit.did.audit.compare_sink": "Compare the audit log with the copy of the sink",
  "audit.did.notification.send": "A notification was held back, as there were too many",
  "audit.did.socket.connect": "Connect to the core of Vilicus",
  "audit.did.egress.connect": "Connect to a server outside",
  "audit.did.tool.list": "Ask which tools there are",
  "audit.did.tool.call": "Use a tool",
  "audit.did.tool.request": "Ask for something that Vilicus did not understand",
  "audit.did.plugin.state": "Use what a plugin keeps for itself",
  "audit.did.events.replay": "Give an event to a module again",
  "sink.title": "A copy of the end of the audit log",
  "sink.explanation": "Whoever has full control of this server could write another audit log. A server elsewhere, the remote audit sink, is sent the end of the log every quarter of an hour, so that such a change can be found afterwards. Set it on a machine that nobody can reach from this one.",
  "sink.learns": "Whoever runs it learns the address your connection comes from, when Vilicus runs and when it is backed up. Not what is in the log, nor when something happens.",
  "sink.key": "Only this Vilicus can read that copy, with its keys. Vilicus makes no backup yet: if you lose this server, the copy is worth nothing.",
  "sink.none": "There is none yet: a log that is written again by whoever controls this server would not be noticed.",
  "sink.now": "The sink there is now",
  "sink.since": "Set on {when:instant}.",
  "sink.taken": "It last said that it kept a record on {when:instant}.",
  "sink.taken.none": "It has kept no record yet.",
  "sink.failing": "It has kept nothing since {when:instant}. Vilicus goes on trying.",
  "sink.url": "Address of the sink",
  "sink.url.hint": "It begins with https:// and ends with a long path that is hard to guess. If the server is at home, name it first among the servers on the household network.",
  "sink.set": "Send it there",
  "sink.remove": "Remove this sink",
  "sink.back": "Back",
  "sink.confirm.set": "Vilicus will send the end of its audit log to this address, every quarter of an hour:",
  "sink.confirm.replaces": "If there is a sink already, it gets nothing more. Keep the copy it has.",
  "sink.confirm.remove": "Nothing is sent to this server any more. A change of the audit log by whoever controls the server of Vilicus can then not be found. Keep the copy it has:",
  "alerts.list.title": "Alerts",
  "alerts.list.explanation": "What Vilicus has to tell you, the latest first. You see it here whether your data is locked or not.",
  "alerts.list.seen_means": "Marking an alert as seen is for you alone. It changes nothing of what the alert is about, and settles nothing.",
  "alerts.list.none": "There is no alert for you.",
  "alerts.list.asking": "Waiting for your alerts.",
  "alerts.list.failed": "Your alerts could not be read. There may be some that you do not see here.",
  "alerts.list.old": "What is below may be out of date.",
  "alerts.mark": "Mark as seen",
  "alerts.mark_all": "Mark all shown here as seen",
  "alerts.seen": "Seen",
  "alerts.new": "New",
  "alerts.security": "About security",
  "alerts.raised": "On {when:instant}",
  "alerts.raised.first": "For the first time on {when:instant}",
  "alerts.over": "Over since {when:instant}",
  "alerts.times": {
    by: "times",
    cases: {
      one: "It happened {times:number} time.",
      other: "It happened {times:number} times."
    }
  },
  "alerts.left_out": {
    by: "all",
    cases: {
      one: "{all:number} other alert that you have not seen does not fit here. Mark those you have read as seen, and it comes.",
      other: "{all:number} other alerts that you have not seen do not fit here. Mark those you have read as seen, and they come."
    }
  },
  "alerts.left_out.security": {
    by: "security",
    cases: {
      one: "{security:number} of them is about security.",
      other: "{security:number} of them are about security."
    }
  },
  "alerts.left_out.seen": {
    by: "seen",
    cases: {
      one: "{seen:number} older alert that you have seen is not shown.",
      other: "{seen:number} older alerts that you have seen are not shown."
    }
  },
  "alerts.unseen": {
    by: "all",
    cases: {
      one: "{all:number} new alert",
      other: "{all:number} new alerts"
    }
  },
  "alerts.unseen.security": {
    by: "all",
    cases: {
      one: "{all:number} new alert, about security",
      other: "{all:number} new alerts, at least one about security"
    }
  },
  "alerts.unread": "Alerts, not read yet",
  "alerts.show_new": {
    by: "all",
    cases: {
      one: "Show {all:number} alert that came meanwhile",
      other: "Show {all:number} alerts that came meanwhile"
    }
  },
  "alerts.waiting": "You are not admitted to the household yet, so this page shows only what is about you. A notification can come for something else, which is not for you to see.",
  "alerts.own": "Your account now",
  "alerts.own.explanation": "If there is more here than you know of, somebody else may have a way into your account.",
  "alerts.passkeys": {
    by: "count",
    cases: {
      one: "{count:number} passkey",
      other: "{count:number} passkeys"
    }
  },
  "alerts.devices": {
    by: "count",
    cases: {
      one: "{count:number} paired browser",
      other: "{count:number} paired browsers"
    }
  },
  "alerts.unknown": "Vilicus has an alert that this page does not know",
  "alerts.unknown.do": "The page is older than the server. Load it again to read the alert.",
  "alert.field.member": "Member",
  "alert.field.by": "Who did it",
  "alert.field.in_name_of": "By somebody at the server, with a passphrase typed as that of",
  "alert.field.kept_passkeys": "Passkeys they keep, which open nothing now: {count:number}",
  "alert.field.unpaired_devices": "Browsers that are not paired any more: {count:number}",
  "alert.field.revoked_passkeys": "Passkeys that stopped working: {count:number}",
  "alert.field.revoked_devices": "Browsers that are not paired any more, or got a new key: {count:number}",
  "alert.field.passkeys_then": "Passkeys they had then: {count:number}",
  "alert.field.devices_then": "Paired browsers then, with the new one: {count:number}",
  "alert.field.paired_then": "Paired browsers then: {count:number}",
  "alert.field.account": "Whose account",
  "alert.field.not_as_asked": "It is not as it was asked for.",
  "alert.field.public": "With an address that the internet may reach.",
  "alert.field.not_public": "Without an address that the internet can reach.",
  "alert.field.overlay": "Through an overlay network too, such as Tailscale.",
  "alert.field.not_added": "Who was to be added",
  "alert.field.added": "Who was added",
  "alert.field.refused": "Who was refused",
  "alert.field.answered_by": "Who answered for them",
  "alert.field.answered": "That is the adult who answered for them.",
  "alert.field.stuck_consumer": "What does not end",
  "alert.field.recipient": "Whose notifications",
  "alert.field.server": "Server, by the name that the administration typed",
  "alert.field.range": "Addresses it may have",
  "alert.field.replaced": "Until then",
  "alert.field.module": "Part of Vilicus",
  "alert.field.partition": "Whose data",
  "alert.field.consumer": "What did not get it",
  "alert.field.dead_letter": "Number of the event",
  "alert.field.socket": "Entrance of the server",
  "alert.field.asked_at": "Asked on {when:instant}",
  "alert.field.at": "Done on {when:instant}",
  "alert.field.ends_at": "It ends on {when:instant}",
  "alert.field.available": "Free: {size:number} MB",
  "alert.field.required": "Needed: {size:number} MB",
  "alert.field.entries_before": "Entries before: {count:number}",
  "alert.field.entries_now": "Entries now: {count:number}",
  "alert.field.logs": "Logs that were replaced: {count:number}",
  "alert.field.passkeys": "Passkeys when they were added: {count:number}",
  "alert.field.devices": "Paired browsers when they were added: {count:number}",
  "alert.field.from_host": "It was begun at the server.",
  "alert.field.not_from_host": "It was begun by the administration, in a browser.",
  "alert.field.is_own": "One of the delays is for something that they asked for themselves.",
  "alert.field.has_sink": "The remote audit sink is on that server, and gets nothing any more either.",
  "alert.who.named": "By the name they chose:",
  "alert.who.gone": "Somebody who is not a member now",
  "alert.who.administrator": "The administration",
  "alert.whose.household": "The whole household",
  "alert.whose.home": "The home",
  "alert.cause.clock_jump": "The clock of the server jumped.",
  "alert.cause.clock_behind": "The clock of the server was behind.",
  "alert.cause.delay_disagreement": "The clock of the server and the time that Vilicus counted do not agree.",
  "alert.change.passkey_added": "A passkey was added.",
  "alert.change.passkey_removed": "A passkey was removed.",
  "alert.change.device_removed": "A browser was removed, and no longer opens Vilicus.",
  "alert.change.passphrase": "The words that open the data were changed.",
  "alert.change.passphrase_and_keys": "The words that open the data, the keys and the recovery paper were changed, because somebody else may have known them.",
  "alert.change.destination": "The alerts go to another place.",
  "alert.adults.member_key_refused": "The keys of a member did not pass a check",
  "alert.adults.member_key_refused.do": "Vilicus gave them no access to the data of the household. What is stored of their keys was changed or damaged. Ask the person who looks after the server what its log says.",
  "alert.adults.wrappers_refused": "The file with the keys of the household was changed",
  "alert.adults.wrappers_refused.do": "Vilicus did not write what is in it, and refused it. Ask the person who looks after the server who touched the files, and whether a backup can be put back.",
  "alert.adults.security_delays_suspended": "The clock of the server cannot be trusted",
  "alert.adults.security_delays_suspended.do": "The delays that protect the household are stopped until somebody has checked the clock. While that is so, a box at the top of each page lets an adult do it. Marking this alert as seen does not.",
  "alert.adults.suspension_acknowledged": "Somebody confirmed the clock of the server",
  "alert.adults.suspension_acknowledged.do": "The delays that protect the household go on, each for the time it still lacks. If the clock was wrong then, tell the others and have it set.",
  "alert.adults.wrappers_missing": "The file with the keys of the household is missing",
  "alert.adults.wrappers_missing.do": "Nobody can unlock their data until it is put back. Ask the person who looks after the server to put it back from a backup.",
  "alert.adults.passkey_counter": "A passkey may have been copied",
  "alert.adults.passkey_counter.do": "Vilicus refused it, because its counter did not go up. If it is yours, do not use it any more: add another one under “Your account”, remove this one there, and tell the person who looks after the server.",
  "alert.adults.wrappers_unchecked": "Vilicus could not tell whether the keys of the household were up to date",
  "alert.adults.wrappers_unchecked.do": "It had just got a new file of its own, so an older file of keys would not have been noticed until now. Ask the person who looks after the server whether they put something back.",
  "alert.adults.wrapper_write_missing": "The last change of the keys of the household is missing",
  "alert.adults.wrapper_write_missing.do": "Vilicus stopped just before it was written, or somebody put an older file back. Ask the person who looks after the server which of the two it is.",
  "alert.adults.core_db_behind": "Vilicus runs on an older copy of its own file",
  "alert.adults.core_db_behind.do": "The delays and the alerts in it are those of that day, and newer ones may be missing. Ask the person who looks after the server whether they put a backup back. If not, somebody else did.",
  "alert.adults.certificate_expiring": "The certificate of Vilicus ends soon",
  "alert.adults.certificate_expiring.do": "After that day, browsers refuse to open Vilicus. Remind the person who looks after the server to renew it.",
  "alert.adults.audit_chain_broken": "The audit log was changed or damaged",
  "alert.adults.audit_chain_broken.do": "It says who did what in Vilicus, and what it says of the time before may be false. Your data is not touched by this. The administration has the same alert: ask what happened, and ask somebody else as well if the answer does not convince you.",
  "alert.adults.private_destination_named": "Vilicus may now reach a server on the household network",
  "alert.adults.private_destination_named.do": "The administration named it. If nobody at home knows this server, ask why it was done.",
  "alert.adults.member_enrolled": "Somebody is a member of the household now",
  "alert.adults.member_enrolled.do": "If you do not know them, or nobody told you, ask the person who looks after the server at once. This version cannot remove a member yet.",
  "alert.adults.private_destination_removed": "Vilicus may not reach a server on the household network any more",
  "alert.adults.private_destination_removed.do": "The administration took it back. If your alerts went through that server, no notification reaches you any more, and you find them only here.",
  "alert.adults.audit_sink_set": "The end of the audit log is now copied to another server",
  "alert.adults.audit_sink_set.do": "The administration set it. A server that was set before gets nothing any more. If you do not know this server, ask whose it is.",
  "alert.adults.audit_sink_removed": "The audit log is not copied to another server any more",
  "alert.adults.audit_sink_removed.do": "The administration removed that server. Whoever controls the server of Vilicus could now change the log without anybody noticing. Ask why it was done.",
  "alert.adults.audit_sink_unreached": "The server with the copy of the audit log takes nothing",
  "alert.adults.audit_sink_unreached.do": "Until it does again, a change of the log would not be seen from there. Ask the person who looks after the server to see whether that server runs.",
  "alert.adults.administrator_recovered": "The administration of Vilicus has a new passkey",
  "alert.adults.administrator_recovered.do": "Somebody used the recovery paper of the administration, and what it had before is over. This opens nothing of yours. If none of you did it, somebody has that paper and controls the server: take the server off the network before it is used again.",
  "alert.adults.admin_code_replacing": "The administration asked for a new recovery paper",
  "alert.adults.admin_code_replacing.do": "The one there is may be lost, or somebody else may have read it. It stays good until the server has made the next one. If none of you asked, somebody else has the browser and the passkey of the administration: tell the person who looks after the server at once.",
  "alert.adults.administrator_unchecked": "Whose passkey the administration has was not checked",
  "alert.adults.administrator_unchecked.do": "That step was passed over at the server, so the passkey may be somebody else’s. Ask the person who looks after the server to have it checked: they ask for another recovery paper in the administration, then run “sudo vilicus bootstrap finish” at the server.",
  "alert.adults.wrong_passphrases_at_host": "Somebody failed several times in a row, at the server, to act as a member",
  "alert.adults.wrong_passphrases_at_host.do": "If it was not that member, somebody who controls the server tries to guess what unlocks their data. Find out who it is.",
  "alert.adults.adult_added": "Another adult was added to the household",
  "alert.adults.adult_added.do": "They have no data of the household yet. Any adult can refuse them, for a day at least: under “Adults who were added”, or at the server with “sudo vilicus member veto”. If nobody told you, ask the member in whose name it was done. If it was not them, somebody else can act in their name at the server: refuse the new member, take the server off the network, and find out who.",
  "alert.adults.addition_ended": "Somebody was not added to the household after all",
  "alert.adults.addition_ended.do": "The time was over, the data of the member who added them was locked, or Vilicus stopped. To add them still, it has to be begun again at the server.",
  "alert.adults.adult_admitted": "An adult who was added is admitted to the household",
  "alert.adults.adult_admitted.do": "Nobody refused them in time. They have what the household shares from their next unlock on. If they are not to have it, have them suspended at the server with “sudo vilicus member suspend”.",
  "alert.adults.addition_taken_over": "An adult took over the addition of somebody",
  "alert.adults.addition_taken_over.do": "No adult answered for them since a suspension. The time to refuse them has begun again: “Adults who were added” says until when.",
  "alert.adults.adult_refused": "Somebody who was added to the household was refused",
  "alert.adults.adult_refused.do": "They cannot sign in any more, and got nothing of what the household shares. What they stored is lost. To add them still, it has to be begun again at the server. If nobody told you, ask the adult named here whether it was them.",
  "alert.adults.member_suspended": "A member is suspended",
  "alert.adults.member_suspended.do": "They are signed out everywhere and cannot come in until the suspension is lifted, which this version cannot do yet. None of their data is lost. Somebody they added waits until another adult takes that over, under “Adults who were added”. If nobody told you, ask the member in whose name it was done: somebody else may have done it at the server.",
  "alert.adults.exposure_changing": "Where Vilicus can be reached is about to change",
  "alert.adults.exposure_changing.do": "Another alert says where it can be reached since. If none comes, or if nobody told you of the change, ask who has access to the server.",
  "alert.adults.exposure_changed": "Where Vilicus can be reached has changed",
  "alert.adults.exposure_changed.do": "If nobody told you, ask who has access to the server.",
  "alert.adults.exposure_unknown": "Vilicus does not know from where it can be reached",
  "alert.adults.exposure_unknown.do": "Somebody changed it at the server. The internet may reach the page where one signs in. “sudo vilicus status” at the server looks again. If nobody told you, ask who has access to the server.",
  "alert.adults.device_paired": "A browser was paired with a member at the server",
  "alert.adults.device_paired.do": "With this browser and a passkey of the member, one comes in as them. If it is your account and it was not you, or if the member knows nothing of it, ask who has access to the server. An adult can suspend the member there.",
  "alert.adults.member_reenrolled": "A member who lost their passkeys got back in, from the server",
  "alert.adults.member_reenrolled.do": "They made a new passkey, with a token from the server. If it is your account and it was not you, or if the member knows nothing of it, somebody else can come in as them: suspend the member at the server, and ask who has access to it.",
  "alert.adults.account_changed": "An account was changed",
  "alert.adults.account_changed.do": "If it is yours and it was not you, or if there is a passkey or a browser more than you know of, somebody else came in as you: look at “Your account” and remove the passkey and the browser that are not yours. If it is the account of somebody else, ask them whether it was them. An adult can suspend a member at the server.",
  "alert.adults.kill_switch_triggered": "All assistants and plugins were stopped",
  "alert.adults.kill_switch_triggered.do": "What each of you had unlocked was locked with it: unlock it again as usual. They stay stopped until an adult lets them act again, from the notice on each page. Ask first why they were stopped.",
  "alert.adults.kill_switch_lifted": "An adult let the assistants and the plugins act again",
  "alert.adults.kill_switch_lifted.do": "It takes the passkey of that adult. If it was not them, stop everything once more, and look with them at who can use their devices.",
  "alert.administrator.migration_failed": "A file could not be brought to the new version",
  "alert.administrator.migration_failed.do": "The file is kept as it was, and that part of Vilicus does not run for this data. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.newer_than_code": "A file is newer than this version of Vilicus",
  "alert.administrator.newer_than_code.do": "That part of Vilicus does not run for this data. Was an older version installed? Put the newer one back.",
  "alert.administrator.dead_letter": "A part of Vilicus did not manage to handle an event",
  "alert.administrator.dead_letter.do": "Vilicus keeps the event aside, and the next ones go on. This version cannot send it again yet. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.module_faulted": "A part of Vilicus failed and is stopped",
  "alert.administrator.module_faulted.do": "What it was doing was undone, and it does nothing more for this data. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.event_expired": "An event waited too long",
  "alert.administrator.event_expired.do": "The part of Vilicus that should have got it was not there in time. The event is kept aside, and this version cannot send it again yet. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.no_space_to_migrate": "The disk of the server is too full",
  "alert.administrator.no_space_to_migrate.do": "A file could not be brought to the new version, and is kept as it was. Make room on the disk: Vilicus tries again at the next unlock.",
  "alert.administrator.file_not_served": "A file could not be opened",
  "alert.administrator.file_not_served.do": "Nothing of it is shown until the next unlock, when Vilicus tries again. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.malformed_outbox_row": "An event in a file could not be read",
  "alert.administrator.malformed_outbox_row.do": "Vilicus passed it over, and the next ones go on. The file may be damaged. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.link_refused": "A link between two parts of Vilicus was refused",
  "alert.administrator.link_refused.do": "It led to nothing that exists, and was not kept. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.consumer_stuck": "A part of Vilicus does not come to an end",
  "alert.administrator.consumer_stuck.do": "It serves that data again once Vilicus was restarted: “sudo systemctl restart vilicus.target”.",
  "alert.administrator.clocks_moved": "The clock of the server moved",
  "alert.administrator.clocks_moved.do": "No delay was running, so nothing is stopped. See that the server sets its clock by itself.",
  "alert.administrator.core_db_opened_late": "Vilicus could open its own file only some time after it started",
  "alert.administrator.core_db_opened_late.do": "Until then no delay went on and no alert was sent. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.intruder_refused": "A program tried to talk to Vilicus in the place of another",
  "alert.administrator.intruder_refused.do": "Vilicus refused it. No program of the server should do that. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.socket_stuck": "A program of the server keeps Vilicus from answering the others",
  "alert.administrator.socket_stuck.do": "Stop that program. If that does not help, restart Vilicus: “sudo systemctl restart vilicus.target”. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.egress_proxy_away": "Vilicus cannot reach the network",
  "alert.administrator.egress_proxy_away.do": "Until it can, it sends no notification, among other things. Its log says why: “sudo journalctl -u vilicus-egress”.",
  "alert.administrator.audit_writer_away": "The audit log takes no entry",
  "alert.administrator.audit_writer_away.do": "Until it does, Vilicus refuses what cannot be undone, and keeps the entries of the rest aside. Its log says why: “sudo journalctl -u vilicus-audit”.",
  "alert.administrator.audit_spool_full": "There is hardly any room left for the entries of the audit log",
  "alert.administrator.audit_spool_full.do": "The log takes none, and those that wait fill the space there is. Vilicus refuses more and more until it is solved. Its log says why: “sudo journalctl -u vilicus-audit”.",
  "alert.administrator.audit_spool_altered": "Somebody changed an entry that waited for the audit log",
  "alert.administrator.audit_spool_altered.do": "It is missing in the log now. Only somebody who controls the server can do that. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.audit_entry_lost": "An entry may be missing in the audit log",
  "alert.administrator.audit_entry_lost.do": "Something was done or refused, and the log may not have it. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.audit_entry_refused": "An entry will not be in the audit log",
  "alert.administrator.audit_entry_refused.do": "The log has another one in its place, or it cannot be read any more. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.audit_log_replaced": "Another audit log took the place of the last one",
  "alert.administrator.audit_log_replaced.do": "If you began a new log yourself, this is what to expect. If not, look for the old one in your backups. You are told again each day until you run “sudo vilicus audit acknowledge” at the server. Marking this alert as seen does not do that.",
  "alert.administrator.audit_end_lost": "The audit log lost its last entries",
  "alert.administrator.audit_end_lost.do": "Its end was cut, an older copy was put back, or the file is damaged. If you did not mean it, keep a copy of the log, and look for the last whole one in your backups. You are told again each day until you run “sudo vilicus audit acknowledge” at the server. Marking this alert as seen does not do that.",
  "alert.administrator.audit_end_unchecked": "Vilicus does not know whether the audit log still has its end",
  "alert.administrator.audit_end_unchecked.do": "If it was cut, that is not noticed for now. At the server, run “sudo vilicus audit verify”.",
  "alert.administrator.audit_chain_broken": "The audit log was changed or damaged",
  "alert.administrator.audit_chain_broken.do": "Keep a copy of it as it is, and find out what changed it. At the server, “sudo vilicus status” says where, and “sudo vilicus audit verify” checks it again. The adults have this alert too.",
  "alert.administrator.audit_chain_unchecked": "The audit log has not been checked for two weeks",
  "alert.administrator.audit_chain_unchecked.do": "Each check fails, so a change would not be noticed. At the server, run “sudo vilicus audit verify”.",
  "alert.administrator.member_enrolled": "The household has its first member",
  "alert.administrator.member_enrolled.do": "If it was neither you nor somebody you let do it, somebody else has the administration or controls the server, and nothing in this household is yours alone. Stop Vilicus with “sudo systemctl stop vilicus.target”, and find out who it is before you set it up again.",
  "alert.administrator.household_unknown": "The files of Vilicus do not belong together",
  "alert.administrator.household_unknown.do": "One of them is older than the others, or they are of two installations. No member can sign in. Nothing is lost: put all files of one backup back together, then run “sudo systemctl restart vilicus.target”.",
  "alert.administrator.gateway_socket_missing": "Vilicus could serve nobody over the network",
  "alert.administrator.gateway_socket_missing.do": "If that is so again, run “sudo systemctl restart vilicus.target” at the server. The log of the server says more: “sudo journalctl -u vilicus-core”.",
  "alert.administrator.certificate_expiring": "The certificate of Vilicus ends soon",
  "alert.administrator.certificate_expiring.do": "After that day, browsers refuse to open Vilicus. Put a renewed one in its place at the server.",
  "alert.administrator.notifications_held": "There were too many notifications in an hour",
  "alert.administrator.notifications_held.do": "Vilicus held some back. The next one tells of all that waits, and no alert is lost: each is on this page of the account it is for.",
  "alert.administrator.administrator_unchecked": "It was not checked that the passkey of the administration is yours",
  "alert.administrator.administrator_unchecked.do": "That step was passed over at the server, so the passkey may be somebody else’s. Ask for another recovery paper on the home page, then run “sudo vilicus bootstrap finish” at the server, with a private window open.",
  "alert.administrator.account_changed": "Your account was changed",
  "alert.administrator.account_changed.do": "If it was you, there is nothing to do. If not, or if there is a passkey or a browser more than you know of, somebody else came in as you. Look at “Your account”, remove the passkey that is not yours, and tell the person who looks after the server at once.",
  "alert.administrator.alerts_dropped": "There were too many alerts to keep them all",
  "alert.administrator.alerts_dropped.do": "Some that were not about security are gone, and are not shown here. The log of the server says more: “sudo journalctl -u vilicus-core”.",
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
  "error.setup.code_mistyped": "This is not a setup code: a character is wrong, missing or too many. Compare it with the one the server shows.",
  "error.setup.code_refused": "This is not the code Vilicus is waiting for. On the server, “sudo vilicus status” shows the right one.",
  "error.setup.code_expired": "This code no longer works. On the server, “sudo vilicus bootstrap token” gives you a new one.",
  "error.setup.code_used": "This code was already used, and each works only once. On the server, “sudo vilicus bootstrap token” gives you a new one. If somebody else used this one, that also ends the setup they opened.",
  "error.setup.too_many_tries": "Too many tries came from the address of this device. Wait half a minute, then try again. If they were not yours, open this page on a device that is on the same network as the server, or on the server itself, at https://127.0.0.1:8444",
  "error.setup.session_ended": "This browser no longer has the setup: it waited too long, or a new code was made. On the server, “sudo vilicus bootstrap token” gives you a new code. Then reload this page.",
  "error.setup.secret_not_copied": "One of these groups is not what the secret has there. Compare your paper with the secret, and correct the paper.",
  "error.setup.secret_over": "The secret on your paper is good for nothing any more: Vilicus was restarted, or could not keep it. Cross it out, and start again with a new one.",
  "error.setup.from_outside": "Until Vilicus has its administrator, it answers the household network alone, and your reverse proxy says that this device comes from the internet. If the device is at home, your router sends it out and back in. On the server, the README of the package, in /usr/share/doc/vilicus, says what to do.",
  "error.setup.name_refused": "This is not a whole name. It needs a dot, as in home.example.org, and has no port and no path.",
  "error.setup.name_is_address": "This is an address in numbers, and passkeys need a name.",
  "error.setup.name_not_reached": "Vilicus could not tell that this browser reached it at this name. Reload this page and check again.",
  "error.login.refused": "Vilicus does not accept this passkey. Try another one, or ask the person who administers Vilicus.",
  "error.passkey.changed": "This passkey has changed since it was registered, so Vilicus no longer accepts it. Sign in with another one and register this one again. If you have no other, ask the person who administers Vilicus.",
  "error.login.expired": "This took too long, or this attempt was already used. Sign in again.",
  "error.login.unchecked": "Nobody signs in here before the check at the server. Go on there, and sign in when it says so. If the command there was ended, the operator has to run the same one again.",
  "error.check.of_member": "This is the passkey of a member of the household, not the administrator’s. If both are yours, try again with the administrator’s. If you have only this one, do not go on.",
  "error.check.passkey_copied": "This is the administrator’s passkey, but its counter went back: there may be a copy of it, so it is not accepted. If you have the admin recovery code, bring the administrator back at the server with it. If not, set up a new instance.",
  "error.check.not_awaited": "Your passkey is right, but the server is waiting for no number. Run the command there, and use your passkey here once it asks for the number.",
  "error.registration.expired": "This took too long, or this attempt was already used. Start again.",
  "error.registration.refused": "Vilicus cannot take this passkey. Try with another device.",
  "error.session.ended": "Your session is over. Sign in again.",
  "error.session.unproven": "Vilicus asks for your passkey again. Open Vilicus in another tab to show it, then come back and try again. What is on this page stays.",
  "error.request.unsigned": "This browser did not sign what it sent. Sign in again.",
  "error.request.refused": "Vilicus did not recognise this browser. Sign in again: that also ends the session it had, if somebody copied it.",
  "error.request.replayed": "This browser and Vilicus no longer agree on where your session was. This happens when the data of the browser comes from a backup. Sign in again.",
  "error.session.renewed": "Your session has changed since. Nothing was done. Try again.",
  "error.member.name": "Vilicus cannot show this name. Take one of 1 to 40 characters, and no code.",
  "error.pairing.code_mistyped": "This is not a pairing code. Compare it with the one the server shows.",
  "error.pairing.code_refused": "Vilicus does not accept this pairing code. The server gives a new one.",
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
  "error.instance.admin_only": "Only the person who administers Vilicus can do this.",
  "error.push.host": "This is not the name of a server, or not a port. A name looks like push.example.org, and a port is a number from 1 to 65535.",
  "error.push.topic": "Vilicus cannot use this topic. Reload this page to get another one.",
  "error.push.token": "This is not an access token. Copy it again, without spaces.",
  "error.push.guessable": "Somebody could guess this topic. Reload this page to get another one.",
  "error.push.too_many": "Vilicus sent many tests in the last hour. Wait a while, then send another.",
  "error.push.not_sent": "The test did not go out. The name of the server may be wrong, or its certificate. A server at home has to be named first. Or Vilicus has just started. Check this, then send another.",
  "error.push.over": "This test is over. Send another one.",
  "error.push.reference": "These are not the letters and digits of the last test. Look at the newest notification.",
  "error.private_destination.host": "This is not the name of a server. Write a name such as push.home.arpa, without https:// and not an address.",
  "error.private_destination.port": "This is not a port. It is a number from 1 to 65535.",
  "error.private_destination.range": "This is not a range of a home network. Write its first address and its length, such as 192.168.1.0/24. It is within 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7.",
  "error.private_destination.too_many": "There are too many servers in the list. Remove one that you no longer need.",
  "error.private_destination.unknown": "This server is not in the list any more. Reload the page.",
  "error.unlock.passphrase": "This passphrase does not unlock your data. Look at what you typed. The next try has to wait: a second at first, longer each time, and up to five minutes.",
  "error.unlock.tries_used": "The passphrase was wrong too often in a row. Show with your passkey that it is you, and you can try again.",
  "error.unlock.too_soon": "The last passphrase was wrong, so the next try has to wait, for up to five minutes. Try again later.",
  "error.unlock.in_flight": "Your data is being unlocked already, in another tab or browser. Try again in a moment.",
  "error.unlock.locked_meanwhile": "Your data was locked while you were unlocking it, and stays locked. Unlock it again if you want to.",
  "error.unlock.window": "Your data can be unlocked for a day at most. Choose a shorter time.",
  "error.unlock.keys_refused": "The keys on the server are not those that Vilicus wrote. Your data stays locked, whatever passphrase you type, and every adult is told. Ask the person who administers Vilicus.",
  "error.setup.other_household": "The files on the server have a household that Vilicus does not know. Nobody can be added before all files of one backup are put back together.",
  "error.member_addition.over": "This person does not wait any more: somebody refused them, or took them over.",
  "error.member_addition.admitted": "This person was admitted meanwhile and has what the household shares. If they are not to have it, have them suspended at the server with “sudo vilicus member suspend”.",
  "error.kill_switch.not_kept": "Everything is stopped, but the server could not store it: it lasts until Vilicus is started again, and nobody was told. Try once more.",
  "error.kill_switch.changed": "This changed in the meantime. Look at it once more.",
  "error.kill_switch.not_theirs": "Only an adult can have the assistants act again. Ask one of them.",
  "error.clock.not_suspended": "There is nothing to confirm about the clock any more.",
  "error.clock.moved_again": "The clock moved again, or Vilicus was started again. Look at the time once more, then confirm.",
  "error.clock.not_theirs": "You cannot confirm this yourself. Ask another adult.",
  "error.audit_sink.url": "This is not an address Vilicus can send to. It is https://, the name of a server, its port if that is not 443, and a path of plain letters, digits, hyphens, dots and slashes.",
  "error.audit_sink.unknown": "This sink is not set any more. Reload the page.",
  "error.passphrase.unchanged": "This is the passphrase you have already. Choose another one.",
  "error.unlock.needed": "Your data has to be unlocked for this. Unlock it, and start again.",
  "error.passkey.last": "This is your only passkey. Add another one first.",
  "error.passkey.confirms_itself": "You confirmed with the passkey you want to remove. Start again, and confirm with another one: it stays, so it has to work.",
  "error.passphrase.not_admitted": "You can only change your passphrase once you have what the household shares. “Adults who were added” says how far that is. Nothing has changed.",
  "error.passphrase.no_room": "The server does not have enough disk space to change your keys. Nothing has changed. Tell the person who looks after it.",
  "error.account.being_checked": "Your passkey, or this browser, is still to be checked at the server. Finish that there first, then come back.",
  "error.audit_log.unread": "Vilicus could not read its audit log just now. This does not mean that it is empty. Try again in a moment.",
  "error.audit_log.in_flight": "The audit log is being read for you already, in another tab or browser. Try again in a moment.",
  "error.audit_log.locked": "Your data is locked, and what the audit log says about you with it. Unlock it on the home page.",
  "error.audit_log.page_over": "Vilicus does not know any more where you were in the log. Read the end of the log again.",
  "error.passphrase.too_long": "This passphrase is too long.",
  "error.passphrase.character": "This passphrase contains a character that is hard to type again. Remove it.",
  "error.passphrase.combining_marks": "One letter of this passphrase has too many accents. Remove some of them.",
  "error.passphrase.too_short": "This passphrase is too short. Let chance choose: five words from a dictionary that you open without looking, or 16 characters.",
  "error.passphrase.too_guessable": "This passphrase is too easy to guess. Let chance choose: five words from a dictionary that you open without looking, or 16 characters."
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
  "instance.not_set_up.explanation": "Vilicus n’a pas encore d’administrateur. La personne qui l’a installé doit terminer la configuration : sur le serveur, « sudo vilicus status » dit comment.",
  "setup.code_needed": "Configurer Vilicus",
  "setup.code_needed.explanation": "Vilicus est installé, et personne ne l’administre encore. Un code que seul le serveur montre prouve que c’est le tien. Si tu n’as pas installé Vilicus, ferme cette page.",
  "setup.step.command": "Dans un terminal sur le serveur, lance cette commande :",
  "setup.command.status": "sudo vilicus status",
  "setup.command.token": "sudo vilicus bootstrap token",
  "setup.command.restart": "sudo vilicus bootstrap restart",
  "setup.command.certificate": "sudo install -D -m u=rw,go= fullchain.pem /etc/credstore/vilicus.tls-certificate",
  "setup.command.key": "sudo install -D -m u=rw,go= privkey.pem /etc/credstore/vilicus.tls-key",
  "setup.command.gateway": "sudo systemctl reload-or-restart vilicus-gateway",
  "setup.step.fingerprint": "Elle montre une empreinte SHA-256. Le certificat de cette page doit avoir la même. Si elles sont différentes, arrête-toi là : cette page n’est pas celle de ton serveur.",
  "setup.fingerprint.how": "Comment la trouver ?",
  "setup.fingerprint.where": "L’avertissement à côté de l’adresse de cette page mène à son certificat, et les empreintes sont parmi ses détails.",
  "setup.fingerprint.compare": "Compare-les en entier. Les deux-points et les majuscules ne comptent pas.",
  "setup.fingerprint.chrome": "Chrome en montre deux, en minuscules et sans deux-points. Prends celle du certificat, pas celle de la clé publique.",
  "setup.fingerprint.firefox": "Firefox la coupe : clique dessus pour la voir en entier.",
  "setup.step.code": "Elle montre un code de configuration. Tape-le ici.",
  "setup.code": "Code de configuration",
  "setup.code.hint": "Les majuscules, les espaces et les tirets ne comptent pas. Le code sert une seule fois, et le serveur dit combien de temps il reste valable.",
  "setup.open_it": "Commencer la configuration",
  "setup.trying": "Vérification du code.",
  "setup.code_in_doubt": "Vilicus n’a pas répondu. Réessaie. S’il dit alors que le code a déjà servi, demandes-en un nouveau au serveur : sudo vilicus bootstrap token",
  "setup.hand": "Prépare d’abord",
  "setup.hand.name": "Un nom pour Vilicus, comme home.example.org, et un certificat pour ce nom. La page suivante dit où les obtenir.",
  "setup.hand.device": "L’appareil avec lequel tu administreras Vilicus, avec un verrouillage d’écran ou une clé de sécurité.",
  "setup.hand.phone": "Un téléphone avec une application qui montre des notifications, ou ton propre serveur de notifications. Vilicus doit pouvoir t’alerter quand aucune page n’est ouverte.",
  "setup.hand.paper": "De quoi noter sur papier deux codes, montrés une seule fois.",
  "setup.proxy_silent": "Ton proxy inverse ne dit pas d’où viennent les visiteurs, donc Vilicus ne peut pas refuser ceux d’internet. Garde le proxy fermé à internet tant que Vilicus n’a pas d’administrateur.",
  "setup.admin_needed": "Crée ta clé d’accès",
  "setup.admin_needed.explanation": "Avec elle, tu deviens l’administrateur. Seul ce navigateur peut continuer la configuration. Ton appareil crée maintenant une clé d’accès, avec laquelle tu te connecteras désormais. Il n’y a pas de mot de passe.",
  "setup.swap_accepted": "Cette machine a un swap qui n’est pas chiffré, ou dont on ne le sait pas. Quelqu’un a accepté sur le serveur que Vilicus démarre avec : des clés et des données ouvertes peuvent donc se retrouver en clair sur son disque. Sur le serveur, « sudo vilicus status » dit ce qui a été accepté.",
  "setup.admin.before": "Avant de continuer",
  "setup.admin.browser": "Prends le navigateur avec lequel tu administreras Vilicus, et pas une fenêtre privée. Vilicus connaîtra ce navigateur, et aucun autre pour l’instant.",
  "setup.admin.device": "Ton appareil te demande ton empreinte, ton visage ou son code.",
  "setup.admin.server": "Reste près du serveur, ou connecté à lui. L’étape suivante s’y passe, et avant elle rien ne remplace une clé d’accès perdue.",
  "setup.admin.make": "Créer ma clé d’accès",
  "setup.admin.not_given": "Ton appareil n’a pas créé de clé d’accès. Tu as annulé, cela a pris trop de temps, ou cet appareil ne peut pas en garder. Réessaie, ou prends une clé de sécurité.",
  "setup.admin.no_storage": "Ce navigateur ne garde rien pour Vilicus, et tu ne pourrais pas te connecter avec lui. Quitte la fenêtre privée, ou autorise ce site à garder des données, puis recharge cette page.",
  "setup.admin.in_doubt": "Vilicus n’a pas répondu, et n’a peut-être rien enregistré. Recharge cette page. Si elle propose de nouveau de créer la clé d’accès, fais-le, et supprime la première de ton appareil.",
  "setup.admin_made": "Passe sur le serveur",
  "setup.admin_made.explanation": "Vilicus a son administrateur. Tant que l’étape suivante n’est pas faite, rien ne remplace une clé d’accès perdue.",
  "setup.made.sign_in": "Le serveur te fait d’abord vérifier ta clé d’accès dans une fenêtre privée. Ferme ici tous les onglets de Vilicus, celui-ci aussi. À la fin, il te demande de te connecter avec ce navigateur : ouvre l’adresse de Vilicus dans un nouvel onglet, et recharge-la avec le bouton du navigateur, en tenant la touche Maj si tu en as une. Cela écarte une ancienne page que ton navigateur a pu garder.",
  "setup.made.refused": "Vilicus n’accepte pas ta clé d’accès",
  "setup.made.refused.explanation": "Vilicus a un seul administrateur, et le serveur n’a pas encore confirmé qui c’est. Si cette clé d’accès est bien celle que tu as créée, quelqu’un d’autre a peut-être mis la sienne à sa place : ne continue pas cette configuration. Sur le serveur, « sudo vilicus status » dit quoi faire.",
  "setup.server": "Continue sur le serveur",
  "setup.server.explanation": "Il reste une étape sur le serveur, à faire avant toutes les autres. Elle vérifie que l’administrateur, c’est bien toi, et te donne le code de secours de l’administrateur : sans lui, rien ne remplace une clé d’accès perdue.",
  "setup.signed_in.explanation": "Le serveur attendait seulement que tu te connectes ici, et c’est fait. Continue avec la commande sur le serveur. Si elle ne tourne plus, relance-la : elle ne demandera rien d’autre.",
  "setup.number": "Tape ce nombre sur le serveur",
  "setup.number.explanation": "La commande lancée sur le serveur demande le nombre affiché sur cette page. Elle montre ensuite le code de secours de l’administrateur.",
  "setup.number.words": "{number:text}",
  "setup.number.not_asked": "Si le serveur ne demande aucun nombre, ou refuse celui-ci, ne va pas plus loin : relance la commande sur le serveur. Ne donne ce nombre à personne.",
  "setup.destination": "Choisis où Vilicus t’alerte",
  "setup.destination.explanation": "Le code de secours de l’administrateur est valable. Vilicus a maintenant besoin d’un moyen de t’alerter quand aucune page n’est ouverte, par exemple avant la fin de son certificat.",
  "alerts.app": "Reçois les alertes sur ton téléphone",
  "alerts.app.install": "Installe l’application ntfy sur ton téléphone. Elle est gratuite, et se trouve dans les magasins d’applications.",
  "alerts.app.subscribe": "Dans l’application, abonne-toi à ce sujet :",
  "alerts.app.subscribe.own": "Dans l’application, abonne-toi à ce sujet, en y choisissant ton propre serveur :",
  "alerts.app.allow": "Autorise l’application à montrer des notifications quand le téléphone le demande.",
  "alerts.topic": "Sujet",
  "alerts.topic.words": "{topic:text}",
  "alerts.topic.secret": "Vilicus a tiré ce sujet au hasard pour toi. Garde-le pour toi : qui le connaît voit quand Vilicus t’alerte. Les notifications ne disent pas à propos de quoi.",
  "alerts.server": "Quel serveur transmet les notifications ?",
  "alerts.server.explanation": "Il les porte de Vilicus à ton téléphone. Il voit quand Vilicus t’alerte, et pas à propos de quoi.",
  "alerts.server.app": "ntfy.sh, le serveur de l’application",
  "alerts.server.app.explanation": "Un serveur sur internet : il apprend aussi l’adresse de ta connexion à internet. Rien à installer chez toi.",
  "alerts.server.home": "Un serveur à moi, à la maison",
  "alerts.server.own": "Un serveur à moi, sur internet",
  "alerts.server.own.explanation": "Un serveur à toi est le meilleur choix si tu en as un. Il doit comprendre ce que comprend ntfy, en HTTPS avec TLS 1.3.",
  "alerts.host": "Nom du serveur",
  "alerts.token": "Jeton d’accès, si le serveur en demande un",
  "alerts.home": "Nomme d’abord ton serveur",
  "alerts.home.explanation": "Sur le réseau de la maison, Vilicus ne joint que les serveurs que tu nommes. Si c’est déjà fait, continue.",
  "alerts.home.name": "Nommer un serveur de mon réseau",
  "alerts.send": "Envoyer un test",
  "alerts.trying": "Un instant. Cela peut prendre une demi-minute.",
  "alerts.sent_in_doubt": "Vilicus n’a pas répondu. Si la notification arrive, continue ici. Sinon, reviens en arrière et envoie un autre test.",
  "alerts.arrived": "Que montre la notification ?",
  "alerts.arrived.explanation": "Un test est en route vers ton téléphone. Il finit par 8 lettres et chiffres entre parenthèses. Ils sont valables 10 minutes.",
  "alerts.reference": "Les 8 lettres et chiffres",
  "alerts.check": "Vérifier",
  "alerts.nothing": "Rien n’est arrivé ?",
  "alerts.nothing.explanation": "Compare lettre par lettre le sujet de l’application avec celui de Vilicus. Regarde si le téléphone autorise l’application à montrer des notifications. Puis envoie un autre test.",
  "alerts.nothing.back": "Revenir et en envoyer un autre",
  "alerts.kept_in_doubt": "Vilicus n’a pas répondu. Recharge cette page : elle dit si cette étape est faite.",
  "alerts.changed_in_doubt": "Vilicus n’a pas répondu. Reviens à ton compte : il dit depuis quand les alertes vont là où elles vont.",
  "alerts.back": "Revenir",
  "alerts.confirm": "Vilicus y envoie un test. Une fois le test arrivé, tes alertes vont là, et plus à l’endroit d’avant.",
  "alerts.confirm.token": "Avec le jeton d’accès que tu as tapé.",
  "alerts.lost_phone": "Si tu as perdu le téléphone qui reçoit tes alertes, choisis un autre endroit pour elles.",
  "alerts.change": "Changer où Vilicus t’alerte",
  "alerts.change.explanation": "Les alertes vont au même endroit que jusqu’ici, tant que le test n’est pas arrivé au nouveau.",
  "alerts.keep": "Ne rien changer",
  "setup.destination_again": "Tu reçois bien tes alertes ?",
  "setup.destination_again.explanation": "Le code de secours de l’administrateur t’a permis de revenir. Vilicus t’alerte toujours au même endroit qu’avant, peut-être sur un téléphone que tu as perdu. Vérifie cet endroit, ou choisis-en un autre. En attendant, tu peux te servir de tout le reste.",
  "setup.destination_again.else": "Ou d’abord",
  "alerts.there": "L’endroit où vont tes alertes",
  "alerts.there.explanation": "Vilicus y envoie un test. S’il t’arrive, tape ce qu’il montre.",
  "alerts.there.send": "Y envoyer un test",
  "alerts.there.other": "Choisir un autre endroit",
  "alerts.there.nothing": "Le téléphone est peut-être perdu, ou son serveur de notifications ne répond pas. Reviens en arrière pour réessayer ou choisir un autre endroit. Tu peux aussi le faire plus tard : d’ici là, Vilicus continue d’essayer de t’alerter à l’endroit actuel.",
  "setup.secret": "Note le secret de sauvegarde",
  "setup.secret.explanation": "Les sauvegardes de Vilicus sont chiffrées. Si le serveur est perdu, seul ce secret les ouvre : garde-le ailleurs que sur le serveur.",
  "setup.secret.paper": "Prépare de quoi écrire sur papier. Vilicus montre le secret une seule fois, puis t’en demande des morceaux.",
  "setup.secret.what_for": "Personne ne peut te le redonner. Sans lui, aucune sauvegarde ne peut être restaurée.",
  "setup.secret.not_admin_code": "Ce n’est pas le code que le serveur t’a montré. Écris sur le papier à quoi sert chacun des deux.",
  "setup.secret.show": "Montrer le secret de sauvegarde",
  "setup.secret.write": "Secret de sauvegarde",
  "setup.secret.words": "{secret:text}",
  "setup.secret.once": "Note-le en entier. Ne le prends pas en photo et ne l’enregistre pas sur cet appareil. Si tu quittes cette page maintenant, Vilicus fait un autre secret, et celui-ci ne sert plus à rien.",
  "setup.secret.written": "Je l’ai noté",
  "setup.secret.type": "Tape ces groupes depuis ton papier",
  "setup.secret.group": "Groupe {group:number}",
  "setup.secret.confirm": "Vérifier",
  "setup.secret.see_again": "Revoir le secret",
  "setup.secret.trying": "Un instant. Cela peut prendre quelques secondes.",
  "setup.secret.in_doubt": "Vilicus n’a pas répondu. Recharge cette page. Si elle propose encore de montrer un secret, celui de ton papier ne sert plus à rien : recommence avec un nouveau.",
  "setup.finished": "Vilicus est prêt",
  "setup.finished.explanation": "L’administrateur, les alertes et le secret de sauvegarde sont prêts. Il reste à ajouter le premier membre du foyer.",
  "setup.second_passkey": "Tu as une seule clé d’accès. Si tu la perds, le code de secours de l’administrateur est le seul moyen de revenir. Une deuxième clé d’accès, sur un autre appareil, serait plus sûre. Tu peux l’ajouter sous « Ton compte ».",
  "recovery.title": "Revenir comme administrateur",
  "recovery.explanation": "Cette page sert à l’administrateur de Vilicus qui a perdu sa clé d’accès. Si ce n’est pas toi, ferme-la.",
  "recovery.code_never_here": "Ne tape jamais le code de secours de l’administrateur sur cette page. Il se tape uniquement sur le serveur.",
  "recovery.command": "sudo vilicus admin recover",
  "recovery.step.code": "Là-bas, tape le code de secours de l’administrateur, celui de ton papier.",
  "recovery.step.token": "Le serveur montre alors un jeton d’administrateur. C’est ce jeton que tu tapes ici.",
  "recovery.token": "Jeton d’administrateur",
  "recovery.token.hint": "Il est fait de groupes de quatre caractères. Les majuscules, les espaces et les tirets ne comptent pas. Il sert une seule fois, et le serveur dit combien de temps il reste valable. Si tu l’as déjà tapé dans ce navigateur, tape-le encore.",
  "recovery.token.give": "Continuer",
  "recovery.token.trying": "Vérification du jeton.",
  "recovery.token.is_code": "On dirait le code de secours de l’administrateur. Il n’a pas été envoyé. Tape-le uniquement sur le serveur, qui te donne ensuite un jeton pour cette page.",
  "recovery.token.mistyped": "Ce n’est pas un jeton d’administrateur : un caractère est faux, manque ou est en trop. Compare-le avec celui que montre le serveur.",
  "recovery.token.refused": "Vilicus n’attend pas ce jeton. Sur le serveur, « sudo vilicus admin recover » t’en donne un.",
  "recovery.token.expired": "Ce jeton n’est plus valable. Sur le serveur, « sudo vilicus admin recover » t’en donne un nouveau.",
  "recovery.token.used": "Ce jeton a déjà servi, et chacun ne sert qu’une fois. Sur le serveur, « sudo vilicus admin recover » t’en donne un nouveau. Si quelqu’un d’autre a utilisé celui-ci, cela lui ferme aussi la porte.",
  "recovery.too_many_tries": "Trop d’essais sont venus de l’adresse de cet appareil. Attends une demi-minute, puis réessaie. Le jeton reste valable pendant ce temps.",
  "recovery.ended": "Ce navigateur ne peut plus créer la clé d’accès : il a trop attendu, ou un nouveau jeton a été fait. Sur le serveur, « sudo vilicus admin recover » te donne un nouveau jeton.",
  "recovery.in_doubt": "Vilicus n’a pas répondu. Réessaie.",
  "recovery.passkey.in_doubt": "Vilicus n’a pas répondu : on ne sait pas encore si ta nouvelle clé d’accès est enregistrée. Réessaie : Vilicus regarde alors cette même clé d’accès, et tu n’en crées pas d’autre.",
  "recovery.passkey.not_known": "On ne sait pas si ta nouvelle clé d’accès est enregistrée. Sur le serveur, « sudo vilicus status » dit si l’administrateur est revenu. Dans les deux cas, continue là-bas avec « sudo vilicus admin recover », avec le même code : tu reçois un nouveau jeton.",
  "recovery.passkey": "Crée ta nouvelle clé d’accès",
  "recovery.passkey.former": "Dès qu’elle est enregistrée, toutes tes anciennes clés d’accès cessent de marcher, et toutes tes sessions prennent fin. Les adultes du foyer sont prévenus. Un appareil qui garde une ancienne clé peut te proposer les deux : prends la plus récente, et supprime l’ancienne.",
  "recovery.passkey.browser": "Prends le navigateur avec lequel tu administreras Vilicus, et pas une fenêtre privée.",
  "recovery.made.explanation": "Ta nouvelle clé d’accès est enregistrée, et les anciennes ne marchent plus. Tu ne peux rien faire d’autre dans Vilicus tant que le serveur n’a pas vérifié que c’est bien toi. Ton code de secours de l’administrateur reste valable jusqu’à ce que le serveur te donne le suivant.",
  "recovery.server.explanation": "Il reste une étape sur le serveur, à faire avant toutes les autres. Elle vérifie que c’est bien toi, et te donne le prochain code de secours de l’administrateur. Celui que tu as reste valable jusque-là. Si quelqu’un d’autre a pu le lire, fais-la tout de suite.",
  "check.title": "Vérifie ta clé d’accès",
  "check.explanation": "Cette page sert à la commande « sudo vilicus bootstrap finish », pendant qu’elle tourne sur le serveur. Ouvre-la dans une fenêtre privée, et utilise la clé d’accès que tu as créée pour Vilicus. Ici, tu ne te connectes pas.",
  "check.use": "Utiliser ma clé d’accès",
  "check.number": "C’est bien la clé d’accès de l’administrateur. Tape maintenant ce nombre sur le serveur :",
  "check.number.for_whom": "Ne le donne à personne. Ferme ensuite cette fenêtre.",
  "check.known_browser": "Ce navigateur connaît déjà Vilicus, donc la vérification ne prouverait rien. Ferme toutes les fenêtres privées, ouvres-en une nouvelle, et va à cette adresse.",
  "check.not_given": "Cette fenêtre n’a donné aucune clé d’accès. Tu as annulé, cela a pris trop de temps, ou elle n’a pas la tienne. Essaie encore, ou sur un appareil qui l’a.",
  "check.refused": "Ce n’est pas la clé d’accès de l’administrateur. Si c’est bien celle que tu as créée pour ce Vilicus, quelqu’un d’autre a peut-être mis la sienne à sa place : ne va pas plus loin. Si tu en as pris une autre par erreur, utilise la bonne ici.",
  "replace.open": "Remplacer le code de secours de l’administrateur",
  "replace.title": "Remplacer le code de secours de l’administrateur",
  "replace.explanation": "Fais-le si son papier est perdu, ou si quelqu’un d’autre a pu le lire.",
  "replace.works_until": "Le code actuel reste valable jusqu’à ce que le serveur ait fait le suivant. Termine sur le serveur juste après.",
  "replace.server": "Il te faut un terminal sur le serveur, et de quoi écrire sur papier.",
  "replace.hand": "Ta clé d’accès le confirme, et les adultes du foyer sont prévenus.",
  "replace.ask": "Demander un nouveau code",
  "replace.keep": "Garder le code",
  "replace.confirm": "Le serveur fait un autre code de secours de l’administrateur, et celui d’avant cesse alors de marcher.",
  "setup.command.finish": "sudo vilicus bootstrap finish",
  "setup.name_needed": "Donner un nom à Vilicus",
  "setup.name_needed.explanation": "Seul ce navigateur peut maintenant configurer Vilicus. Le foyer ouvrira Vilicus à un nom, avec un certificat que les navigateurs acceptent. Une adresse en chiffres ne suffit pas : il faut un nom pour les clés d’accès.",
  "setup.name": "Nom de ce Vilicus",
  "setup.name.hint": "Un nom entier, comme home.example.org, sans port.",
  "setup.name.understood": "Vilicus sera à l’adresse https://{host:text}",
  "setup.names.which": "Quel nom utiliser ?",
  "setup.names.dns": "Un nom gratuit d’un service de DNS dynamique",
  "setup.names.dns.explanation": "Le service te donne un nom sous le sien. Un programme du serveur obtient le certificat et le renouvelle par le DNS (DNS-01), donc rien n’a besoin d’être ouvert sur internet.",
  "setup.names.private": "Un nom de ton réseau privé",
  "setup.names.private.explanation": "Un réseau superposé, comme Tailscale, peut donner au serveur un nom et son certificat. Chaque appareil du foyer doit alors rejoindre ce réseau.",
  "setup.names.private.android": "Android n’a de place que pour un VPN à la fois. L’application de ce réseau et le tunnel de Vilicus ne peuvent pas fonctionner ensemble.",
  "setup.names.private.listen": "Cette version de Vilicus ne répond pas encore sur les adresses de ces réseaux qui commencent par 100.64 à 100.127. Une prochaine le fera, une fois l’interface nommée avec « vilicus instance listen ».",
  "setup.names.authority": "Un nom à toi, avec ta propre autorité",
  "setup.names.authority.explanation": "Tu fabriques toi-même le certificat, pour un nom que le DNS de la maison connaît. Il faut alors installer ton autorité sur chaque téléphone et chaque ordinateur du foyer.",
  "setup.source": "D’où vient le certificat ?",
  "setup.source.files": "De fichiers sur le serveur",
  "setup.source.files.explanation": "Tu mets le certificat et sa clé sur le serveur. Aucune clé ne passe par cette page.",
  "setup.source.proxy": "D’un proxy inverse",
  "setup.source.proxy.explanation": "C’est ton proxy qui a le certificat. À toi de veiller à ce qu’il n’expire pas : Vilicus ne le voit pas. Le chiffrement qui résiste aussi à un futur ordinateur quantique s’arrête au proxy, si le proxy le propose.",
  "setup.name.before": "Avant de prendre ce nom",
  "setup.name.keep": "Choisis un nom que tu garderas. Les clés d’accès sont liées à un nom : avec un autre, chacun devrait enregistrer les siennes à nouveau.",
  "setup.name.https": "Une fois la configuration terminée, les navigateurs n’ouvrent plus ce nom qu’en HTTPS, sur tous les ports, pendant un an après chaque visite.",
  "setup.name.others": "Il doit donc servir à Vilicus seul. Un autre service à ce nom ne s’ouvrirait plus en HTTP simple. Un service en HTTPS, sur un autre port, recevrait les sessions de Vilicus.",
  "setup.name.expiry": "Si le certificat expire ou est perdu, les navigateurs bloquent l’accès du foyer jusqu’à ce qu’il y en ait un nouveau, sans moyen de passer outre.",
  "setup.name.use": "Utiliser ce nom",
  "setup.name.another": "Choisir un autre nom",
  "setup.name_in_doubt": "Vilicus n’a pas répondu, et l’a peut-être fait quand même. Recharge cette page. Si elle n’existe plus, ouvre Vilicus à son nom.",
  "setup.name_chosen": "Vérifier le nom",
  "setup.name_chosen.explanation": "Vilicus prend ce nom dès que ce navigateur l’a joint à cette adresse. Jusque-là, tu peux en choisir un autre.",
  "setup.certificate": "Le certificat",
  "setup.files.explanation": "Sur le serveur, dans le dossier qui contient les deux fichiers :",
  "setup.files.certificate": "Copie le certificat. Son fichier doit aussi contenir ceux qui mènent à son autorité.",
  "setup.files.key": "Copie sa clé.",
  "setup.files.restart": "Fais-les lire à Vilicus.",
  "setup.files.renewal": "Le programme qui renouvelle le certificat doit refaire ces trois étapes à chaque fois.",
  "setup.proxy.ports": "Le proxy sert ce nom sur les ports 443 et 8443, et transmet chacun à son propre port de Vilicus.",
  "setup.proxy.host": "Il laisse l’en-tête Host tel que le navigateur l’a envoyé, avec son port.",
  "setup.proxy.closed": "Il reste fermé à internet jusqu’à la fin de la configuration.",
  "setup.proxy.guide": "Le README du paquet, dans /usr/share/doc/vilicus, donne les réglages de Vilicus et du proxy.",
  "setup.finding.behind_proxy": "Vilicus attend ton proxy, et ne voit pas son certificat.",
  "setup.finding.ready": "Vilicus a un certificat pour ce nom, valable jusqu’au {until:instant}.",
  "setup.finding.own_authority": "Personne d’autre ne se porte garant de son autorité. C’est normal si c’est la tienne : un appareil accepte le certificat une fois ton autorité installée dessus.",
  "setup.finding.missing": "Vilicus n’a pas encore de certificat.",
  "setup.finding.incomplete": "Il manque un des deux fichiers : il faut à Vilicus le certificat et sa clé.",
  "setup.finding.unreadable": "Vilicus ne peut pas lire ces fichiers comme un certificat et sa clé, au format PEM.",
  "setup.finding.other_key": "La clé n’est pas celle de ce certificat.",
  "setup.finding.other_name": "Le certificat est pour un autre nom.",
  "setup.finding.expired": "Le certificat a expiré.",
  "setup.finding.not_yet_valid": "Le certificat n’est pas encore valable. Vérifie aussi l’horloge du serveur.",
  "setup.finding.chain_incomplete": "Le fichier ne contient que le certificat. Il lui faut aussi celui de l’autorité qui l’a donné, souvent dans un fichier nommé fullchain.pem.",
  "setup.finding.refused": "Vilicus ne peut pas utiliser ce certificat. Sur le serveur, « journalctl -u vilicus-gateway » dit pourquoi.",
  "setup.check": "La vérification",
  "setup.check.explanation": "Ce navigateur va maintenant joindre Vilicus à son nom. Il n’y arrive que si le nom mène au serveur et s’il accepte le certificat.",
  "setup.check.proxy": "Derrière un proxy, cela vérifie le certificat du proxy, et pas le chemin entre le proxy et Vilicus.",
  "setup.check.browser": "Prends un navigateur où tu n’as jamais accepté d’avertissement pour ce nom : il accepterait aussi un mauvais certificat.",
  "setup.check.device": "Ouvre aussi https://{host:text} sur un deuxième appareil. Pour l’instant il montre une erreur de Vilicus, et c’est normal. Un avertissement sur le certificat ne l’est pas.",
  "setup.check.run": "Vérifier et prendre ce nom",
  "setup.checking": "Connexion à Vilicus à son nom.",
  "setup.check.not_yet": "Vilicus n’est pas encore prêt pour ce nom. Regarde ce qu’il dit du certificat, puis réessaie.",
  "setup.not_reached": "Ce navigateur n’a pas joint Vilicus à son nom. Ouvre l’adresse dans un nouvel onglet pour voir pourquoi. S’il t’avertit, il n’accepte pas le certificat. S’il ne trouve rien, le nom ne mène pas au serveur.",
  "setup.address": "https://{host:text}",
  "setup.too_many_tries.at_name": "Trop d’essais ont été faits sur cette page. Si ton proxy inverse est ouvert sur internet, ferme-le jusqu’à la fin de la configuration. Attends ensuite une demi-minute, puis réessaie.",
  "setup.named": "Vilicus a son nom",
  "setup.named.explanation": "La configuration continue à ce nom, et cette page ne sert plus. Son certificat temporaire n’existe plus.",
  "setup.moved.code": "Sur le serveur, demande un nouveau code de configuration :",
  "setup.moved.open": "Ouvre ensuite Vilicus à son nom, et tape le code là-bas :",
  "setup.moved.devices": "Si un appareil du foyer t’avertit d’un problème de certificat à cette adresse, ne passe pas outre.",
  "setup.moved.lost": "Si plus aucun navigateur n’ouvre cette page, cette commande permet de recommencer avec un autre nom :",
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
  "passkey.name.administration": "Administration ({host:text})",
  "passkey.name.member": "Membre - {name:text} ({host:text})",
  "passkey.of_administration": "La clé d’accès que tu as choisie est celle de l’administration. La tienne, comme membre, commence par « Membre ». Réessaie avec elle.",
  "passkey.of_member": "La clé d’accès que tu as choisie est la tienne comme membre. Celle de l’administration commence par « Administration ». Réessaie avec elle.",
  "sign_in.two": "Tu as deux clés d’accès ici. Celle qui commence par « Membre » et ton nom est la tienne dans le foyer. Celle qui commence par « Administration » ne sert qu’à administrer Vilicus.",
  "action.administer": "Administrer Vilicus",
  "notice.one_passkey": "Tu n’as qu’une clé d’accès",
  "notice.one_passkey.why": "Si tu la perds, ou si Vilicus la refuse parce qu’elle a changé, tu ne peux plus te connecter, et cette version de Vilicus ne sait pas encore te faire revenir. Avec une deuxième, sur un autre appareil, tu continues.",
  "notice.one_passkey.why.administrator": "Si tu la perds, ou si Vilicus la refuse parce qu’elle a changé, tu ne peux plus te connecter sans le serveur et le code de ton papier. Avec une deuxième, sur un autre appareil, tu continues.",
  "notice.one_passkey.go": "Ajouter une deuxième clé d’accès",
  "notice.no_destination": "Les alertes ne te parviennent pas",
  "notice.no_destination.why": "Depuis plus d’un jour, Vilicus n’a aucun endroit où t’alerter quand aucune page n’est ouverte. Si quelqu’un d’autre utilisait ton compte, tu ne l’apprendrais pas.",
  "notice.no_destination.go": "Choisir où Vilicus t’alerte",
  "profile.title": "Ton compte",
  "profile.trying": "Un instant.",
  "profile.back": "Revenir à ton compte",
  "profile.passkeys": "Tes clés d’accès",
  "profile.passkey.since": "Clé d’accès ajoutée le {when:instant}",
  "profile.passkey.synced": "Le service qui la garde pour toi peut la copier sur tes autres appareils.",
  "profile.passkey.bound": "Elle reste sur l’appareil ou la clé de sécurité où elle a été créée.",
  "profile.passkey.used": "Dernière connexion avec elle le {when:instant}",
  "profile.passkey.unused": "Aucune connexion avec elle jusqu’ici",
  "profile.passkey.remove": "Retirer cette clé d’accès",
  "profile.add": "Ajouter une clé d’accès",
  "profile.add.how": "Ton navigateur demande où garder la nouvelle : choisis un autre appareil ou une clé de sécurité. Ensuite, tu la confirmes avec une clé d’accès que tu as déjà.",
  "profile.add.held": "L’appareil choisi a déjà une clé d’accès à toi. Prends-en un autre.",
  "profile.add.confirm": "Si tu confirmes, qui a la nouvelle clé d’accès se connecte à ta place.",
  "profile.add.confirm.with": "Prends une clé d’accès que tu avais avant, pas la nouvelle. Si tu ne confirmes pas, la nouvelle n’ouvre rien, et tu peux l’effacer de ton appareil.",
  "profile.add.done": "Tu peux maintenant te connecter avec la nouvelle clé d’accès.",
  "profile.add.not_done": "La nouvelle clé d’accès n’ouvre rien : efface-la de l’appareil où elle est.",
  "profile.add.in_doubt": "Reviens à ton compte : si la nouvelle clé d’accès est dans la liste, elle est bonne. Sinon elle n’ouvre rien : efface-la de l’appareil où elle est.",
  "profile.remove.confirm": "Si tu confirmes, cette clé d’accès ne te connecte plus :",
  "profile.remove.confirm.sessions": "Toutes tes autres sessions prennent alors fin. Ce qui est déverrouillé le reste jusqu’à la fin de sa durée.",
  "profile.remove.confirm.with": "Confirme avec une clé d’accès que tu gardes, pas avec celle-ci : cela montre que tu l’as encore.",
  "profile.remove.done": "Elle n’ouvre plus rien : efface-la aussi de ton appareil.",
  "profile.remove.not_done": "Cette clé d’accès est toujours bonne. Ne l’efface pas de ton appareil.",
  "profile.remove.in_doubt": "Ne l’efface pas encore de ton appareil. Reviens à ton compte : tant qu’elle est dans la liste, elle est bonne.",
  "profile.devices": {
    by: "devices",
    cases: {
      one: "{devices:number} navigateur est associé à ton compte.",
      many: "{devices:number} de navigateurs sont associés à ton compte.",
      other: "{devices:number} navigateurs sont associés à ton compte."
    }
  },
  "profile.passphrase": "Elle déverrouille tes données. Si quelqu’un peut la connaître, change-la maintenant.",
  "profile.passphrase.locked": "Pour la changer, déverrouille d’abord tes données, sur la page d’accueil.",
  "profile.passphrase.not_admitted": "Tu ne peux pas encore la changer. Ce sera possible quand tu auras ce que le foyer partage : « Adultes ajoutés » dit où ça en est.",
  "profile.passphrase.not_admitted.meanwhile": "Si tu crains que quelqu’un la connaisse, demande à un autre adulte de suspendre ton compte sur le serveur. Plus personne ne pourra alors se connecter à ta place, et toi non plus. Tes données restent. Cette version de Vilicus ne sait pas encore mettre fin à une suspension.",
  "profile.destination": "Tes alertes",
  "profile.destination.none": "Il n’y a aucun endroit où Vilicus peut t’alerter.",
  "profile.destination.server": "Vilicus t’alerte par ce serveur :",
  "profile.destination.failing": "La dernière alerte n’y est pas arrivée.",
  "profile.destination.since": "Depuis le {when:instant}",
  "profile.destination.changed": "Les alertes vont maintenant là où le test est arrivé. Si ce n’est pas le même endroit qu’avant, une dernière alerte part vers celui d’avant.",
  "profile.language.everywhere": "Elle change sur tous tes appareils, et pour les alertes aussi.",
  "passphrase.title": "Changer ta phrase secrète",
  "passphrase.known": "Est-ce que quelqu’un d’autre peut connaître celle que tu as maintenant ?",
  "passphrase.known.no": "Non, j’en veux juste une autre",
  "passphrase.known.yes": "Oui, ou je ne sais pas",
  "passphrase.known.choose": "Dis d’abord si quelqu’un d’autre peut la connaître.",
  "passphrase.keys.why": "Une autre phrase secrète ne suffit pas dans ce cas : Vilicus change aussi ta clé.",
  "passphrase.keys.paper": "Tu reçois un nouveau secret de secours. Prépare de quoi écrire.",
  "passphrase.keys.locks": "Tes données sont verrouillées, et toutes tes autres sessions prennent fin. Tu les déverrouilles avec la nouvelle phrase secrète.",
  "passphrase.keys.copies": "Qui a une copie du serveur d’avant ouvre toujours ce qu’elle contient, avec la phrase secrète de ce moment-là.",
  "passphrase.current": "La phrase secrète que tu as maintenant",
  "passphrase.next": "La nouvelle",
  "passphrase.chosen": "Nouvelle phrase secrète",
  "passphrase.paper": "Note ton nouveau secret de secours",
  "passphrase.paper.why": "Il remplace celui de ton papier. Rien n’a encore changé.",
  "passphrase.paper.former": "Garde le papier d’avant tant que cette page ne dit pas que le changement est fait. Ensuite il n’ouvre plus rien, et tu le détruis.",
  "passphrase.paper.once": "Note-le en entier, à la main. Ne le prends pas en photo, ne l’imprime pas et ne l’enregistre pas sur cet appareil. Si tu quittes cette page maintenant, rien ne change, et ce secret ne sert à rien.",
  "passphrase.confirm": "Si tu confirmes, la nouvelle phrase secrète déverrouille tes données, et celle d’avant ne le fait plus.",
  "passphrase.confirm.keys": "Ta clé change aussi : le papier que tu viens d’écrire est alors le bon, et celui d’avant n’ouvre plus rien. Garde les deux tant que cette page ne dit pas que c’est fait.",
  "passphrase.confirm.locks": "Tes données sont alors verrouillées, et toutes tes autres sessions prennent fin.",
  "passphrase.done": "Utilise la nouvelle phrase secrète à partir de maintenant.",
  "passphrase.done.keys": "Le nouveau papier est le bon. Détruis celui d’avant : il n’ouvre plus rien. Tes données sont verrouillées : déverrouille-les sur la page d’accueil, avec la nouvelle phrase secrète.",
  "passphrase.not_done": "Ta phrase secrète est toujours celle d’avant.",
  "passphrase.not_done.keys": "Ce changement n’a pas été fait. Raye le papier que tu as écrit pour lui : il n’ouvre rien. Garde celui que tu avais. Si tes données sont maintenant verrouillées, déverrouille-les avec la phrase secrète que tu avais. Des fichiers abîmés, ou un serveur sans place pour les copier, peuvent en être la cause : changer la phrase secrète seule ne demande pas de copie.",
  "passphrase.in_doubt": "Verrouille tes données et déverrouille-les : la phrase secrète qui marche est la bonne.",
  "passphrase.in_doubt.keys": "Garde les deux papiers. Verrouille tes données et déverrouille-les : si la nouvelle phrase secrète marche, le nouveau papier est le bon. Si c’est celle d’avant, le papier d’avant est le bon.",
  "passphrase.over": "Tes données ont été verrouillées, donc le changement commencé ici n’a pas été fait. Si tu as noté un nouveau secret pour lui, raye-le. Si tu as changé ta phrase secrète dans une autre fenêtre, c’est ce que dit cette fenêtre qui compte.",
  "passphrase.paper.over": "Le secret affiché ici ne sert plus à rien : cela a pris trop de temps, Vilicus a redémarré, ou tu as recommencé dans une autre fenêtre. Raye-le. Rien n’a été changé ici. Recommence.",
  "passphrase.known.no.keys": "Ta clé reste la même. Si quelqu’un a quand même une copie du serveur et la phrase secrète que tu as maintenant, il peut ouvrir tes données avec, même ce que tu ajouteras plus tard.",
  "member.unlocked": "Cette version de Vilicus n’a encore rien d’autre à montrer.",
  "member.unlocked.until": "Tes données sont déverrouillées jusqu’au {until:instant}. Si le serveur redémarre, elles se verrouillent plus tôt.",
  "member.no_household": "Tu as tes propres données. Ce que le foyer partage ne t’est pas encore ouvert : les adultes ont d’abord au moins un jour pour te refuser. « Adultes ajoutés » dit où ça en est.",
  "member.locked": "Tes données sont verrouillées",
  "member.locked.explanation": "Ta phrase secrète les déverrouille, pour la durée que tu choisis. D’ici là, personne ne peut les lire ni les modifier, et ce que Vilicus fait pour toi avec elles attend. Les alertes te parviennent quand même.",
  "unlock.how_long": "Déverrouillées pendant",
  "unlock.hours": {
    by: "hours",
    cases: {
      one: "{hours:number} heure",
      many: "{hours:number} d’heures",
      other: "{hours:number} heures"
    }
  },
  "unlock.minutes": {
    by: "minutes",
    cases: {
      one: "{minutes:number} minute",
      many: "{minutes:number} de minutes",
      other: "{minutes:number} minutes"
    }
  },
  "unlock.proposed": "(durée proposée)",
  "unlock.give": "Déverrouiller",
  "unlock.change": "Appliquer cette durée",
  "unlock.trying": "Un instant : Vilicus vérifie ta phrase secrète.",
  "unlock.in_doubt": "Vilicus n’a pas répondu. Tes données sont peut-être déverrouillées quand même : recharge cette page pour le voir.",
  "unlock.another": "Choisir une autre durée",
  "unlock.keep": "Ne rien changer",
  "unlock.sign_out": "Quand tu te déconnectes, tes données restent déverrouillées jusqu’à la fin de leur durée, pour que Vilicus continue à travailler pour toi. « Verrouiller maintenant » y met fin aussitôt, dans tous tes navigateurs.",
  "window.left.hours": "Tes données restent déverrouillées encore {hours:number} h {minutes:number} min.",
  "window.left.minutes": "Tes données restent déverrouillées encore {minutes:number} min.",
  "window.over": "La durée est passée : tes données se verrouillent.",
  "window.unknown": "Tes données sont peut-être déverrouillées. Tu peux les verrouiller sans ta clé d’accès.",
  "window.locked_here": "Tu as verrouillé tes données. Si tu les as déverrouillées depuis dans un autre navigateur, cette page ne l’apprendra qu’avec ta clé d’accès.",
  "window.lock": "Verrouiller maintenant",
  "window.in_doubt": "Vilicus n’a pas répondu. Tes données sont peut-être encore déverrouillées : réessaie.",
  "setup.other_household": "Les fichiers du serveur ne vont pas ensemble",
  "setup.other_household.explanation": "Ils ont les clés d’un foyer que Vilicus ne connaît pas. Cela arrive quand une partie seulement d’une sauvegarde a été remise en place. Rien n’est perdu, et personne ne peut être ajouté pour l’instant. Remets en place tous les fichiers d’une même sauvegarde, puis redémarre Vilicus.",
  "sign_in.unsettled": "Un membre était en cours d’ajout dans ce navigateur, et Vilicus n’a pas encore dit que c’était allé au bout. Si c’est toi qui administres Vilicus, ouvre d’abord l’administration : elle montre comment continuer. Si elle propose encore d’ajouter le premier membre, jette le papier avec le secret de récupération du membre et supprime la clé d’accès qui commence par « Membre » : ils ne servent à rien. Si elle ne le propose pas, ou si quelqu’un d’autre administre Vilicus, connecte-toi avec l’autre bouton. Si Vilicus y refuse ta clé d’accès, rien n’a été gardé, et il en va de même pour les deux.",
  "sign_in.unsettled_alone": "Vilicus n’a pas dit à ce navigateur que ton ajout était allé au bout. Essaie de te connecter. Si Vilicus refuse ta clé d’accès, rien de ce qui est à toi n’a été gardé. Si quelqu’un vérifie cela avec toi au serveur, dis-lui que ta clé d’accès a été refusée. Ensuite, jette le papier avec le secret de récupération, si tu en as écrit un, et supprime la clé d’accès qui commence par « Membre » : ils ne servent à rien.",
  "enroll.start": "Ajouter le premier membre",
  "enroll.not_now": "Pas maintenant",
  "enroll.begin": "Ajoute le premier membre",
  "enroll.begin.explanation": "Pour l’instant, un compte administre Vilicus, et personne du foyer n’en a un. Si tu es les deux, crée maintenant ton propre compte, dans ce navigateur.",
  "enroll.name": "Le nom sous lequel les autres te connaîtront",
  "enroll.name.hint": "Pas besoin que ce soit ton vrai nom. Qui a le serveur peut le lire.",
  "enroll.language": "Ta langue",
  "enroll.language.french": "Français",
  "enroll.language.english": "English",
  "enroll.before": "Avant de continuer",
  "enroll.before.time": "Il faut une dizaine de minutes. Prépare un stylo, du papier, ton téléphone et un dictionnaire.",
  "enroll.before.ends": {
    by: "idle",
    cases: {
      one: "L’ajout s’arrête de lui-même après {idle:number} minute sans étape, et après {whole:number} minutes en tout. Rien n’est alors gardé, et tu recommences.",
      many: "L’ajout s’arrête de lui-même après {idle:number} de minutes sans étape, et après {whole:number} minutes en tout. Rien n’est alors gardé, et tu recommences.",
      other: "L’ajout s’arrête de lui-même après {idle:number} minutes sans étape, et après {whole:number} minutes en tout. Rien n’est alors gardé, et tu recommences."
    }
  },
  "enroll.before.two": "Tu crées une deuxième clé d’accès. Elle commence par « Membre » et ce nom, celle que tu as déjà commence par « Administration ».",
  "enroll.before.administration": "La session de l’administration se ferme. Tu peux la rouvrir depuis la page de connexion.",
  "enroll.ask": "Continuer",
  "enroll.confirm.name": "Voici le premier membre du foyer :",
  "enroll.confirm.language": "Vilicus lui parle dans cette langue : {language:text}.",
  "enroll.confirm.for_good": "Une fois que c’est terminé, il y a un foyer, et on ne peut pas revenir en arrière.",
  "enroll.confirm.which": "C’est pourquoi Vilicus te redemande ta clé d’accès : prends celle qui commence par « Administration ». Celle du nouveau membre vient juste après.",
  "enroll.confirm.back": "Changer le nom ou la langue",
  "enroll.confirmed": "Maintenant, la clé d’accès du nouveau membre",
  "enroll.confirmed.explanation": "Tu as confirmé pour l’administration. La clé d’accès que ton navigateur crée ensuite est nouvelle : elle commence par « Membre » et son nom, et sert à le connecter.",
  "enroll.make": "Créer la clé d’accès de ce membre",
  "enroll.leave": "Ne plus ajouter ce membre",
  "enroll.leave.explanation": "Rien n’est enregistré avant la dernière étape. Si tu arrêtes, recommence comme tu as commencé, depuis l’administration ou avec un nouveau jeton du serveur, et supprime la nouvelle clé d’accès de ton appareil.",
  "enroll_host.title": "Rejoindre le foyer",
  "enroll_host.explanation": "Cette page sert à la personne qui rejoint le foyer, avec un jeton du serveur. Si ce n’est pas toi, ferme-la.",
  "enroll_host.command": "sudo vilicus member add",
  "enroll_host.step.code": "Là-bas, un adulte du foyer tape sa propre phrase secrète. Il n’y a encore aucun membre ? Alors la commande est « sudo vilicus member enroll-first », et c’est le code de secours de l’administrateur qu’on y tape. Ni la phrase secrète ni le code ne se tapent jamais sur cette page.",
  "enroll_host.step.token": "Le serveur montre alors un jeton d’inscription. C’est ce jeton que tu tapes ici.",
  "enroll_host.token": "Jeton d’inscription",
  "enroll_host.token.mistyped": "Ce n’est pas un jeton d’inscription : un caractère est faux, manque ou est en trop. Compare-le avec celui que montre le serveur.",
  "enroll_host.token.refused": "Vilicus n’attend pas ce jeton. La commande sur le serveur t’en donne un.",
  "enroll_host.token.expired": "Ce jeton n’est plus valable. Relance la commande sur le serveur : elle t’en donne un nouveau.",
  "enroll_host.token.used": "Ce jeton a déjà servi, et chacun ne sert qu’une fois. Arrête la commande sur le serveur et relance-la : elle t’en donne un nouveau. Si quelqu’un d’autre a utilisé celui-ci, cela lui ferme aussi la porte.",
  "enroll_host.taken": "Un membre se connecte avec ce navigateur, et un navigateur ne sert qu’à un seul membre. Prends un autre navigateur ou ton propre appareil : le jeton est toujours valable.",
  "enroll_host.ended": "Ce navigateur ne peut plus créer la clé d’accès : le temps est écoulé, sa dernière réponse s’est perdue, ou on y a mis fin sur le serveur. Si tu as créé une clé d’accès qui commence par « Membre », supprime-la. La commande sur le serveur te donne un nouveau jeton.",
  "enroll_host.other_name": "Le serveur a nommé quelqu’un d’autre depuis. Le nom ci-dessus est celui qui compte maintenant. Si c’est le tien, appuie encore sur le bouton. Sinon, ferme cette page.",
  "enroll_host.not_due": "Vilicus n’attend pas de nouveau membre pour l’instant. Sur le serveur, « sudo vilicus status » dit où on en est.",
  "enroll_host.passkey": "Crée ta clé d’accès, {name:text}",
  "enroll_host.passkey.self": "Ce compte devient le tien, et celui de personne d’autre. Si le nom ci-dessus n’est pas le tien, ferme cette page. La personne au serveur te donne le jeton, et ne fait rien ici à ta place.",
  "enroll_host.passkey.browser": "Prends le navigateur avec lequel tu ouvriras Vilicus, et pas une fenêtre privée.",
  "enroll_host.passkey.unsettled": "Quelqu’un a déjà commencé à rejoindre le foyer dans ce navigateur, et Vilicus n’a pas dit ici que c’était allé au bout. Si ce n’était pas toi et que cette personne est maintenant membre, arrête-toi là et prends un autre navigateur ou ton propre appareil : ta clé d’accès prendrait la place de ce qui la connecte ici.",
  "enroll_host.time_over": "Le temps devrait être écoulé. Si rien n’a été terminé dans un autre onglet, la personne qui t’ajoute recommence sur le serveur.",
  "enroll_host.make": "Créer ma clé d’accès",
  "reenroll.title": "Revenir avec ta phrase secrète",
  "reenroll.explanation": "Cette page sert à un membre du foyer qui a perdu toutes ses clés d’accès et connaît encore sa phrase secrète, avec un jeton du serveur. Si ce n’est pas toi, ferme-la.",
  "reenroll.never_first": "Cette page te demande aussi ta phrase secrète, mais seulement après le jeton. Si une page la demande en premier, ferme cette page-là.",
  "reenroll.paired_already": "Un membre se connecte déjà avec ce navigateur. Si c’est toi, continue ici. Si c’est quelqu’un d’autre, prends un autre navigateur ou ton propre appareil.",
  "reenroll.command": "sudo vilicus member reenroll",
  "reenroll.step.passphrase": "Là-bas, tape ton nom puis, quand elle est demandée, ta phrase secrète. Celle de quelqu’un d’autre ne marche pas pour toi.",
  "reenroll.step.token": "Le serveur montre alors un jeton. C’est ce jeton que tu tapes ici.",
  "reenroll.token": "Jeton",
  "reenroll.token.mistyped": "Ce n’est pas un tel jeton : un caractère est faux, manque ou est en trop. Compare-le avec celui que montre le serveur.",
  "reenroll.token.refused": "Vilicus n’attend pas ce jeton. Sur le serveur, « sudo vilicus member reenroll » t’en donne un.",
  "reenroll.token.expired": "Ce jeton n’est plus valable. Sur le serveur, « sudo vilicus member reenroll » t’en donne un nouveau.",
  "reenroll.token.used": "Ce jeton a déjà servi, et chacun ne sert qu’une fois. Sur le serveur, « sudo vilicus member reenroll » t’en donne un nouveau. Si quelqu’un d’autre a utilisé celui-ci, cela lui ferme aussi la porte.",
  "reenroll.ended": "Cela ne continue pas ici : le temps est écoulé, ta phrase secrète a été changée, ou on y a mis fin sur le serveur. Rien n’a été changé ici à ton compte. Si tu as créé une nouvelle clé d’accès, supprime-la de ton appareil. « sudo vilicus member reenroll » sur le serveur te donne un nouveau jeton.",
  "reenroll.time_over": "Le temps devrait être écoulé. Si rien n’a été terminé dans un autre onglet, recommence sur le serveur.",
  "reenroll.passphrase": "Ta phrase secrète, {name:text}",
  "reenroll.passphrase.explanation": "Si le nom ci-dessus n’est pas le tien, ferme cette page. Ta phrase secrète montre que c’est bien toi qui as le jeton. Elle ne déverrouille rien ici.",
  "reenroll.passphrase.wrong": "Ce n’est pas ta phrase secrète. Regarde ce que tu tapes. L’essai suivant doit attendre : une seconde d’abord, puis plus longtemps à chaque fois. Après quelques erreurs, tu recommences sur le serveur.",
  "reenroll.passphrase.tries_used": "La phrase secrète était fausse trop souvent. Rien n’a été changé à ton compte. « sudo vilicus member reenroll » sur le serveur te donne un nouveau jeton.",
  "reenroll.passkey": "Crée ta nouvelle clé d’accès, {name:text}",
  "reenroll.passkey.again": "Ce navigateur n’a plus la clé qui va avec la clé d’accès que tu as créée. Crées-en une autre. Une fois tout terminé, supprime de ton appareil celle dont tu n’as pas besoin.",
  "reenroll.passkey.elsewhere": "Tes anciennes clés d’accès et tes anciens navigateurs marchent comme avant jusqu’à la dernière étape. Tu y choisis lesquels restent.",
  "reenroll.passkey.browser": "Prends le navigateur avec lequel tu ouvriras Vilicus, et pas une fenêtre privée.",
  "reenroll.passkey.make": "Créer ma nouvelle clé d’accès",
  "reenroll.passkey.held": "L’appareil choisi a une clé d’accès à toi que Vilicus connaît. Si tu peux encore t’en servir, il ne t’en faut pas de nouvelle : arrête-toi là, et associe ce navigateur avec « sudo vilicus device pair » sur le serveur. Sinon, choisis un autre appareil ou une clé de sécurité.",
  "reenroll.passkey.other_member": "Un autre membre se connecte avec ce navigateur, et un navigateur ne sert qu’à un seul membre. Aucune clé d’accès n’a été créée. Prends un autre navigateur ou ton propre appareil : « sudo vilicus member reenroll » sur le serveur te donne un nouveau jeton.",
  "reenroll.destination": "Où vont tes alertes",
  "reenroll.destination.explanation": "C’est là que Vilicus t’alerte quand aucune page n’est ouverte, aussi de ce que tu fais ici. Il vérifie donc d’abord qu’un test t’y arrive.",
  "reenroll.there.nothing": "Le téléphone est peut-être perdu, ou son serveur de notifications ne répond pas. Reviens en arrière pour réessayer ou choisir un autre endroit. Sans un endroit où tu es joignable, tu ne peux pas terminer ici.",
  "reenroll.keep": "Ce qui reste de ce que tu avais",
  "reenroll.keep.explanation": "Ne coche que ce que tu as encore et à quoi tu te fies. Tout ce que tu ne coches pas cesse de marcher quand tu termines.",
  "reenroll.keep.this": "Ce navigateur t’était déjà associé. Il reçoit une nouvelle clé, et l’ancienne cesse de marcher.",
  "reenroll.keep.nothing": "Il ne reste rien de ce que tu avais.",
  "reenroll.keep.sessions": "Tes sessions se terminent partout, même là où tu gardes la clé d’accès ou le navigateur, et tes données sont verrouillées. Chaque adulte du foyer en est averti.",
  "reenroll.keep.changed": "Ce que tu avais a changé entre-temps. Regarde de nouveau la liste, et refais ton choix.",
  "reenroll.trying": "Un instant : Vilicus enregistre tout cela.",
  "reenroll.finish": "Terminer",
  "reenroll.done": "Ta nouvelle clé d’accès est enregistrée",
  "reenroll.done.explanation": "Regarde maintenant le serveur : il reste une étape, et personne ne se connecte ici avant qu’il le dise. Connecte-toi alors avec ta nouvelle clé d’accès.",
  "reenroll.done.former": "Si ton appareil propose encore une clé d’accès que tu n’as pas gardée, supprime-la sur lui.",
  "reenroll.done.sign_in": "Aller à la connexion",
  "reenroll.done.not_kept": "La clé d’accès est bonne, mais ce navigateur n’a pas gardé sa clé. Sur le serveur, continue et tape « no » quand il demande si tu es connecté. Autorise ensuite ce site à enregistrer des données, puis associe ce navigateur là-bas avec « sudo vilicus device pair ».",
  "pair.title": "Associer ce navigateur",
  "pair.explanation": "Cette page sert à un membre du foyer qui veut utiliser Vilicus dans ce navigateur aussi. Il faut quelqu’un devant le serveur. Si ce n’est pas toi, ferme-la.",
  "pair.never_here": "Ne tape jamais ta phrase secrète sur cette page. Tu ne la tapes que sur le serveur. Cette page demande le code que le serveur montre ensuite.",
  "pair.keeps": "Prends le navigateur que tu veux garder, et pas de fenêtre privée : une fenêtre privée oublie sa clé quand tu la fermes.",
  "pair.paired_already": "Ce navigateur est déjà associé à un membre. Si tu l’associes à quelqu’un d’autre, ce membre ne pourra plus s’y connecter. Deux membres qui partagent un ordinateur ont chacun leur profil de navigateur.",
  "pair.passkey": "D’abord, ta clé d’accès",
  "pair.passkey.needed": "Un navigateur associé ne laisse entrer personne sans clé d’accès. Vérifie que tu peux utiliser la tienne ici :",
  "pair.passkey.synchronised": "Si tes clés d’accès te suivent grâce à un compte ou à un gestionnaire de mots de passe, connecte-toi d’abord à lui sur cet appareil. Si ce n’est pas possible ici, utilise le téléphone qui a ta clé d’accès.",
  "pair.passkey.phone": "Si ta clé d’accès est sur un téléphone, garde ce téléphone avec toi, même si tu es ici sur un nouveau téléphone, et active le Bluetooth sur les deux. Quand le navigateur demande la clé d’accès, choisis d’utiliser un autre téléphone, et scanne le code affiché. Si ce navigateur ne le propose pas, prends-en un autre.",
  "pair.passkey.security_key": "Si elle est sur une clé de sécurité, garde-la avec toi : tu la branches ici, ou tu la poses contre le téléphone.",
  "pair.passkey.elsewhere": "Si ta seule clé d’accès est sur un autre ordinateur et n’en sort pas, tu ne pourras pas te connecter ici. Arrête-toi là. Ouvre d’abord Vilicus sur cet ordinateur, et ajoute une autre clé d’accès sous « Ton compte », sur ton téléphone ou sur une clé de sécurité.",
  "pair.steps": "Ensuite, sur le serveur",
  "pair.command": "sudo vilicus device pair",
  "pair.step.passphrase": "Là-bas, tape ton nom puis, quand elle est demandée, ta phrase secrète. Celle de quelqu’un d’autre ne marche pas pour toi.",
  "pair.step.code": "Le serveur montre alors un code d’association pendant {minutes:number} minutes. C’est ce code que tu tapes ici.",
  "pair.code": "Code d’association",
  "pair.code.hint": "Seul le serveur donne ce code. Vilicus n’en envoie aucun par message, et personne ne t’appelle pour t’en donner un.",
  "pair.code.mistyped": "Ce n’est pas un code d’association. Compare-le avec celui que montre le serveur.",
  "pair.code.refused": "Vilicus n’accepte pas ce code : il est périmé, il a servi, ou un chiffre est faux. Après quelques codes faux, le bon ne vaut plus rien non plus. « sudo vilicus device pair » en donne un nouveau.",
  "pair.too_many_tries": "Trop d’essais sont venus de l’adresse de cet appareil. Attends une demi-minute, puis réessaie, avec un nouveau code si celui-ci est périmé.",
  "pair.in_doubt": "Vilicus n’a pas répondu. Réessaie une fois avec le même code.",
  "pair.give": "Continuer",
  "pair.trying": "Création de la clé de ce navigateur.",
  "pair.number": "Tape ce nombre sur le serveur",
  "pair.number.words": "{number:text}",
  "pair.number.refused": "Si le serveur refuse ce nombre, tape « stop » là-bas et recommence avec un nouveau code : les quatre derniers chiffres ont peut-être été mal tapés ici. S’il refuse le nombre d’un code bien tapé, ou n’en a demandé aucun, ne va pas plus loin. Quelqu’un est peut-être entre ce navigateur et Vilicus.",
  "pair.number.waiting": "Garde cette page ouverte. Elle continue d’elle-même une fois le nombre tapé. Regarde alors le serveur : il reste une étape.",
  "pair.over": "Ce navigateur n’a pas été associé : le temps est passé, la commande a été arrêtée, ou le nombre n’était pas le bon. Recommence sur le serveur.",
  "pair.not_kept": "Vilicus a associé ce navigateur, mais le navigateur n’a pas gardé sa clé, qui ne sert donc à rien. Sur le serveur, continue et tape « no » quand il demande si tu es connecté : ce navigateur est alors retiré. Autorise ce site à enregistrer des données, puis recommence.",
  "enroll.time_left": {
    by: "minutes",
    cases: {
      one: "Il reste {minutes:number} minute pour toutes les étapes.",
      many: "Il reste {minutes:number} de minutes pour toutes les étapes.",
      other: "Il reste {minutes:number} minutes pour toutes les étapes."
    }
  },
  "enroll.time_over": "Le temps devrait être écoulé. Recharge cette page : elle dit où tu en es.",
  "enroll.too_late": "Le temps a manqué, et rien n’a été gardé. La personne qui t’ajoute recommence sur le serveur.",
  "enroll.elsewhere": "Cette inscription ne continue pas ici. Recharge cette page : elle dit où tu en es.",
  "enroll.in_doubt": "Vilicus n’a pas répondu. Recharge cette page : elle dit comment continuer.",
  "enroll.passphrase": "Choisis ta phrase secrète",
  "enroll.passphrase.explanation": "Elle déverrouille tes données. Ta clé d’accès te connecte, et la phrase secrète ouvre ce qui est à toi : il te faut les deux.",
  "enroll.passphrase.method": "Laisse le hasard choisir : ouvre un dictionnaire cinq fois sans regarder et prends un mot à chaque fois. Ce qu’on invente soi-même est plus facile à deviner qu’il n’y paraît.",
  "enroll.passphrase.own": "Prends-en une que tu n’utilises nulle part ailleurs.",
  "enroll.passphrase.browser": "Si le navigateur propose de la retenir, refuse : elle serait rangée à côté de ta clé d’accès.",
  "enroll.passphrase.nobody": "Personne ne peut te la redonner, pas même qui administre Vilicus.",
  "enroll.passphrase.field": "Phrase secrète",
  "enroll.passphrase.again": "La même, encore une fois",
  "enroll.passphrase.differ": "Les deux ne sont pas identiques. Relis ce que tu as tapé.",
  "enroll.passphrase.see": "Montrer ce que je tape",
  "enroll.passphrase.hide": "Cacher ce que je tape",
  "enroll.passphrase.give": "Prendre cette phrase secrète",
  "enroll.secret": "Note ton secret de secours",
  "enroll.secret.explanation": "Il ouvre tes données si tu oublies ta phrase secrète. Sans l’un ni l’autre, tes données sont perdues pour de bon.",
  "enroll.papers.new": "Ce papier",
  "enroll.papers.new.head": "En haut, écris :",
  "enroll.papers.new.title": "Vilicus - secours - {name:text}",
  "enroll.papers.new.opens": "Il n’est qu’à toi. Qui l’a peut ouvrir tes données et, une fois que tu y as accès, celles du foyer : ne le montre à personne, pas même à qui administre Vilicus.",
  "enroll.papers.new.place": "Garde-le à la maison, avec tes papiers à toi, et jamais avec le secret de sauvegarde.",
  "enroll.papers.before": "Les papiers de la configuration",
  "enroll.papers.before.explanation": "Si c’est toi qui as configuré Vilicus, tu en as deux autres. Regarde la première lettre du code, et écris en haut ce qui manque :",
  "enroll.papers.backup.title": "Vilicus - sauvegardes",
  "enroll.papers.backup": "commence par K. Il ouvre les sauvegardes si le serveur est perdu. Sa place est hors de chez toi.",
  "enroll.papers.admin.title": "Vilicus - administration",
  "enroll.papers.admin": "commence par A. Il rend l’administration, et n’ouvre les données de personne. Garde-le chez toi, mais pas à côté du serveur.",
  "enroll.secret.show": "Montrer mon secret de secours",
  "enroll.secret.once": "Note-le en entier, à la main. Ne le prends pas en photo, ne l’imprime pas et ne l’enregistre pas sur cet appareil. Si tu quittes cette page maintenant, Vilicus fait un autre secret, et celui-ci ne sert plus à rien.",
  "enroll.secret.type": "Tape ces groupes depuis le papier qui commence par R",
  "enroll.secret.in_doubt": "Vilicus n’a pas répondu. Recharge cette page. Si elle propose à nouveau de montrer un secret de secours, celui de ton papier ne sert plus à rien : recommence avec un nouveau.",
  "enroll.destination": "Choisis où Vilicus t’alerte",
  "enroll.destination.explanation": "C’est la dernière étape. Vilicus t’y alerte comme membre, par exemple quand quelqu’un ajoute une clé d’accès à ton compte. Ces alertes sont à part de celles de l’administration.",
  "alerts.server.offered": "Le serveur de l’administration",
  "alerts.server.offered.explanation": "C’est {host:text}. Tu t’y abonnes à un sujet à toi.",
  "alerts.home.by_administrator": "Vilicus ne joint que les serveurs nommés par l’administration. Si le tien n’en est pas, prends-en un autre.",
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
  "device.not_paired.explanation": "Vilicus ne s’ouvre que dans un navigateur associé. Si tu en as associé un, utilise-le dans sa fenêtre habituelle, pas en navigation privée. Si ses données ont été effacées, il faut l’associer de nouveau. Cela se fait sur le serveur, avec la commande « sudo vilicus device pair » et la phrase secrète du membre. Rien d’autre ne donne de code d’association.",
  "device.no_storage": "Ce navigateur ne garde rien pour Vilicus",
  "device.no_storage.explanation": "Vilicus doit garder une clé dans ce navigateur. Autorise ce site à enregistrer des données dans les réglages du navigateur, puis recharge la page.",
  "device.busy": "Vilicus attend un autre onglet",
  "device.busy.explanation": "Un autre onglet de Vilicus attend encore une réponse dans ce navigateur. Ferme les onglets dont tu n’as pas besoin, puis réessaie.",
  "device.other_session": "Un autre onglet a continué",
  "device.other_session.explanation": "Entre-temps, Vilicus a servi dans un autre onglet de ce navigateur. Rien n’a été changé d’ici. Continue dans cet onglet, ou recharge cette page.",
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
  "members.title": "Membres du foyer",
  "members.explanation": "Tu vois qui fait partie du foyer et où en est chaque compte. L’administration n’a aucune clé de leurs données.",
  "members.none": "Aucun membre pour l’instant.",
  "members.unlocked": "Données déverrouillées",
  "members.locked": "Données verrouillées",
  "members.active": "Compte actif",
  "members.waiting": "Personne ajoutée, pas encore admise dans le foyer",
  "members.suspended": "Compte suspendu : personne ne peut s’y connecter",
  "devices.title": "Tes navigateurs et appareils",
  "devices.explanation": "Tu peux utiliser Vilicus sur chacun d’eux. Retire celui que tu ne connais pas, que tu n’as plus ou que tu donnes.",
  "devices.this": "Le navigateur que tu utilises",
  "devices.paired": "Associé le {when:instant}.",
  "devices.signed_in_at": "Dernière connexion le {when:instant}.",
  "devices.unused": "Personne ne s’y est connecté depuis qu’il est associé.",
  "devices.signed_in": "Quelqu’un y est connecté en ce moment.",
  "devices.remove": "Retirer",
  "devices.confirm": "Retirer celui-ci ?",
  "devices.confirm.this": "C’est le navigateur que tu utilises. Ta session s’y termine aussitôt, et il n’ouvre plus Vilicus. Chaque adulte du foyer en est averti.",
  "devices.confirm.other": "Toute session s’y termine aussitôt, et il n’ouvre plus Vilicus. Chaque adulte du foyer en est averti.",
  "devices.confirm.again": "Pour y utiliser Vilicus de nouveau, il faut l’associer sur le serveur, avec la commande « sudo vilicus device pair » et ta phrase secrète.",
  "devices.confirm.last": "C’est le seul que tu as. Ensuite, tu ne peux plus te connecter nulle part, jusqu’à ce que tu associes un navigateur sur le serveur, avec la commande « sudo vilicus device pair » et ta phrase secrète.",
  "devices.confirm.stays": "Tes clés d’accès ne sont pas retirées avec lui. Ce qui est déverrouillé le reste jusqu’à la fin de sa durée, ou jusqu’à ce que tu le verrouilles. Ce qu’un assistant est en train de faire pour toi s’arrête.",
  "devices.confirm.remove": "Le retirer",
  "devices.confirm.keep": "Le garder",
  "devices.removed": "Il est retiré.",
  "devices.gone": "Il était déjà retiré.",
  "devices.in_doubt": "Vilicus n’a pas répondu. Ce qui n’est plus dans la liste est retiré.",
  "private.title": "Serveurs du réseau de la maison",
  "private.explanation": "Vilicus ne joint rien sur ton propre réseau, sauf les serveurs que tu nommes ici. Il en faut un si tes notifications passent par un serveur à la maison.",
  "private.none": "Aucun serveur nommé pour l’instant.",
  "private.since": "Nommé le {when:instant}.",
  "private.host": "Nom du serveur",
  "private.host.hint": "Un nom comme push.home.arpa, pas une adresse. Vilicus demande à ton réseau où il se trouve.",
  "private.port": "Numéro de port",
  "private.port.hint": "443 pour la plupart des serveurs. L’adresse du serveur le dit si c’est un autre.",
  "private.port.is": "Numéro de port : {port:text}",
  "private.range": "Plage d’adresses",
  "private.range.hint": "L’adresse du serveur suivie de /32, comme 192.168.1.20/32. Si cette adresse change de temps en temps, la plus petite plage où elle reste, comme 192.168.1.0/24. Si le nom mène ailleurs, Vilicus ne se connecte pas.",
  "private.name_it": "Nommer ce serveur",
  "private.remove": "Retirer ce serveur",
  "private.back": "Revenir à la liste",
  "private.confirm.name": "Vilicus pourra joindre ce serveur, à une adresse de cette plage et sur ce port seulement. L’assistant et les plugins ne le pourront pas.",
  "private.confirm.remove": "Vilicus ne joindra plus ce serveur. Les notifications qui passent par lui n’arrivent plus, sauf chez ceux qui ont une seconde destination.",
  "private.confirm.replaces": "Ce serveur est déjà dans ta liste. La nouvelle plage remplace celle qu’il a maintenant, pour tous ceux dont les notifications passent par lui :",
  "private.confirm.told": "Chaque adulte du foyer est prévenu. Tant qu’il n’y en a pas, tu es la seule personne prévenue, et les premiers l’apprennent en arrivant. Le journal d’audit le garde.",
  "stop.open": "Arrêter tous les assistants",
  "stop.question": "Arrêter tous les assistants et les plugins ?",
  "stop.what": "Ils s’arrêtent tout de suite, pour tout le foyer. Ce que chacun a déverrouillé se verrouille, et sera à déverrouiller de nouveau. Chaque adulte est prévenu que c’est toi.",
  "stop.back": "Un adulte pourra les laisser agir à nouveau, avec sa clé d’accès. Ce qu’ils étaient en train de faire ne reprendra pas. Ce qu’ils ont déjà envoyé ou modifié reste tel quel.",
  "stop.now": "Les arrêter maintenant",
  "stop.keep": "Ne pas les arrêter",
  "stop.title": "Tous les assistants et les plugins sont arrêtés",
  "stop.done": "Plus rien n’agit tout seul pour le foyer, tant qu’un adulte ne l’autorise pas à nouveau. Ce qui était déverrouillé est verrouillé.",
  "stop.asking": "Vilicus reçoit la demande de les arrêter. Ce n’est pas fait tant que cette page ne le dit pas.",
  "stop.in_doubt": "Vilicus n’a pas confirmé que c’est fait. Les assistants tournent peut-être encore : réessaie. Cela ne fait aucun mal, même s’ils sont déjà arrêtés.",
  "stop.at_server": "Si cela ne suffit pas, cette commande les arrête sur le serveur :",
  "stop.command": "sudo vilicus killswitch",
  "stopped.explanation": "Rien n’agit tout seul pour le foyer, tant qu’un adulte ne l’autorise pas à nouveau.",
  "stopped.since": "Ils ont été arrêtés le {when:instant}.",
  "stopped.people": "Toi, tu peux continuer à utiliser Vilicus.",
  "stopped.not_kept": "Le serveur ne confirme pas l’avoir enregistré. S’il ne l’a pas fait, personne n’a été prévenu, et les assistants pourront agir à nouveau quand Vilicus redémarrera. Essaie encore une fois, c’est sans risque :",
  "stopped.again": "Les arrêter encore une fois",
  "stopped.before": "Avant de les laisser agir à nouveau, cherche pourquoi ils ont été arrêtés.",
  "stopped.who": "L’alerte dit qui l’a fait.",
  "stopped.resume": "Les laisser agir à nouveau",
  "stopped.not_yours": "Un adulte du foyer peut les laisser agir à nouveau, sur son propre appareil.",
  "stopped.not_yours.admin": "Tu ne peux pas les laisser agir à nouveau, ni ici ni sur le serveur. Un adulte du foyer le fait sur son propre appareil.",
  "stopped.confirm": "Si tu confirmes, les assistants et les plugins de tout le foyer pourront agir à nouveau.",
  "stopped.confirm.anew": "Ce qu’ils étaient en train de faire ne reprendra pas. Chacun recommence à neuf quand on en a besoin.",
  "stopped.confirm.told": "Chaque adulte sera prévenu que c’est toi. Le journal d’audit le garde.",
  "stopped.resumed": "Les assistants et les plugins peuvent agir à nouveau. Chaque adulte est prévenu que c’est toi.",
  "stopped.still": "Tous les assistants et les plugins sont toujours arrêtés.",
  "stopped.in_doubt": "Reviens en arrière : cette page dit alors s’ils sont arrêtés.",
  "clock.title": "L’horloge du serveur est à vérifier",
  "clock.cause.clock_jump": "L’horloge du serveur a fait un saut. Elle a pu être réglée, toute seule ou à la main.",
  "clock.cause.clock_jump.ahead": "L’horloge du serveur a fait un saut en avant. Le serveur a pu être en veille entre-temps, ou son horloge a pu être réglée, toute seule ou à la main.",
  "clock.cause.clock_behind": "Au démarrage de Vilicus, l’horloge du serveur était en retard sur la dernière heure qu’il avait vue.",
  "clock.cause.delay_disagreement": "L’horloge du serveur et le temps compté par Vilicus ne concordent pas.",
  "clock.before": "Avant, elle indiquait le {when:instant}.",
  "clock.before.last": "Avant, Vilicus l’avait vue indiquer le {when:instant} pour la dernière fois.",
  "clock.after": "Ensuite, elle indiquait le {when:instant}.",
  "clock.restored": "Elle a été remise depuis, à une minute près.",
  "clock.not_measured": "On ne sait pas de combien elle a bougé : Vilicus n’a pas tourné pendant tout ce temps.",
  "clock.minutes": {
    by: "minutes",
    cases: {
      one: "Cela fait environ {minutes:number} minute.",
      many: "Cela fait environ {minutes:number} de minutes.",
      other: "Cela fait environ {minutes:number} minutes."
    }
  },
  "clock.hours": {
    by: "hours",
    cases: {
      one: "Cela fait environ {hours:number} heure.",
      many: "Cela fait environ {hours:number} d’heures.",
      other: "Cela fait environ {hours:number} heures."
    }
  },
  "clock.days": {
    by: "days",
    cases: {
      one: "Cela fait environ {days:number} jour.",
      many: "Cela fait environ {days:number} de jours.",
      other: "Cela fait environ {days:number} jours."
    }
  },
  "clock.held": "Tant qu’un adulte n’a pas regardé, ceci est en pause :",
  "clock.held.none": "Aucun délai n’attend pour l’instant. Un délai qui commencerait ne se terminerait pas avant qu’un adulte ait regardé l’horloge.",
  "clock.held.adult_veto": "Le délai pendant lequel les adultes peuvent refuser un autre adulte",
  "clock.held.recovery_wait": "L’attente avant la récupération d’un compte",
  "clock.held.other": "Un autre délai qui protège le foyer",
  "clock.own": "L’un d’eux concerne une chose que tu as demandée. Chaque adulte saura que c’est toi qui as vérifié l’horloge.",
  "clock.now": "Le serveur indique maintenant le {when:instant}.",
  "clock.here": "Cet appareil indique le {when:instant}.",
  "clock.differ": "Il y a plus d’une minute d’écart : l’une des deux heures est fausse. Ne confirme pas avant de savoir laquelle.",
  "clock.compare": "Compare l’heure du serveur avec une montre ou un téléphone à l’heure. Si elle est fausse, fais-la d’abord régler par la personne qui s’occupe du serveur.",
  "clock.check": "L’heure du serveur est juste",
  "clock.not_yours": "Tu ne peux pas le confirmer toi-même. Montre-le à un autre adulte, ou à la personne qui s’occupe du serveur.",
  "clock.not_yours.admin": "Tu ne peux pas le confirmer ici. Demande à un adulte du foyer de le faire sur son propre appareil. Ou fais-le sur le serveur, une fois son horloge à l’heure, avec cette commande :",
  "clock.command": "sudo vilicus clock acknowledge",
  "clock.confirm": "Au moment de la demande, l’horloge du serveur indiquait le {when:instant}. Tu confirmes que c’était juste.",
  "clock.confirm.goes_on": "Les délais reprennent alors. Aucun ne raccourcit : chacun prend toujours tout son temps. Si l’horloge est corrigée plus tard, la question te sera posée à nouveau.",
  "clock.confirm.own": "L’un de ces délais concerne une chose que tu as demandée. Chaque adulte en est prévenu.",
  "clock.confirm.told": "Chaque adulte est prévenu que c’est toi. Le journal d’audit le garde.",
  "additions.title": "Adultes ajoutés",
  "additions.explanation": "Un adulte ajouté reçoit ce que le foyer partage au bout d’un jour au moins, quand un autre adulte déverrouille. D’ici là, chaque adulte peut refuser cette personne.",
  "additions.none": "Personne n’attend.",
  "additions.notice": "Une personne a été ajoutée comme adulte et attend",
  "additions.notice.look": "Voir cet ajout, et refuser cette personne si besoin",
  "additions.yours": "Ton ajout à ce foyer est en attente : tu n’as pas encore ce qu’il partage",
  "additions.by": "Répond de cette personne",
  "additions.by_you": "Tu réponds de cette personne : l’ajout a été fait sur le serveur avec ta phrase secrète, ou tu l’as repris à ton compte. Si ce n’était pas toi, annule-le maintenant et change ta phrase secrète.",
  "additions.since": "Inscription le {when:instant}.",
  "additions.delay": "Un refus est possible au moins jusqu’au {until:instant}.",
  "additions.unreached": "Les notifications d’un adulte n’arrivent pas, donc il reste plus de temps pour refuser : jusqu’à ce qu’elles arrivent, et en principe au plus tard jusqu’au {until:instant}.",
  "additions.adult_suspended": "Un adulte est suspendu et ne peut pas refuser, donc il reste plus de temps : en principe jusqu’au {until:instant}, ou jusqu’à la fin de cette suspension.",
  "additions.delay.yours": "Un adulte peut te refuser pendant un certain temps, en principe au plus tard jusqu’au {until:instant}. Ensuite, tu reçois ce partage quand un autre adulte déverrouille.",
  "additions.suspended": "Cette personne est suspendue et ne reçoit rien. Si elle ne doit pas revenir, refuse-la : c’est définitif.",
  "additions.orphaned": "Depuis une suspension, aucun adulte ne répond de cette personne. Elle ne reçoit rien tant qu’un adulte ne reprend pas cet ajout à son compte.",
  "additions.orphaned.yours": "Aucun adulte ne répond de toi pour le moment. Demande à un adulte de reprendre ton ajout à son compte dans Vilicus.",
  "additions.unchecked": "Le délai est passé, mais personne n’a confirmé sur le serveur que c’est bien la personne nommée. Elle ne reçoit rien avant.",
  "additions.unchecked.yours": "Le délai est passé, mais personne n’a confirmé sur le serveur que c’est bien toi. Demande à la personne qui a fait ton ajout.",
  "additions.not_checked": "Personne n’a encore confirmé sur le serveur que c’est bien la personne nommée.",
  "additions.due": "Le délai est passé : cette personne reçoit ce que le foyer partage dès qu’un adulte déverrouille, mais pas tant que tout est arrêté. D’ici là, un refus reste possible.",
  "additions.due.yours": "Le délai est passé : tu reçois ce que le foyer partage quand un autre adulte déverrouille, mais pas tant que tout est arrêté. Si tes données sont alors déverrouillées, verrouille-les puis déverrouille-les.",
  "additions.refuse": "Refuser cette personne",
  "additions.take_back": "Annuler cet ajout",
  "additions.confirm": "Tu refuses cette personne, qui a été ajoutée au foyer :",
  "additions.confirm.own": "Tu annules l’ajout de cette personne :",
  "additions.take_over": "Reprendre cet ajout à mon compte",
  "additions.confirm.over": "Tu réponds désormais de cette personne :",
  "additions.confirm.over.next": "Chaque adulte a de nouveau 24 heures au moins pour la refuser. Ensuite, elle reçoit ce que le foyer partage, une fois son identité confirmée sur le serveur et quand un adulte déverrouille. Ne confirme que si tu sais qui c’est.",
  "additions.confirm.lost": "Sa session se ferme tout de suite et elle ne peut plus se connecter. Ce qu’elle a enregistré depuis son inscription est perdu pour de bon. Elle n’a jamais rien eu du foyer.",
  "additions.confirm.keys": "Ses clés sont effacées du serveur la prochaine fois qu’un adulte déverrouille.",
  "additions.confirm.told": "Chaque adulte apprend que c’est toi. Le journal d’audit le garde.",
  "additions.refused.done": "Sa session est fermée et elle ne peut plus se connecter. Elle ne reçoit rien du foyer.",
  "additions.refused.not_done": "Cette personne n’a pas été refusée. Reviens à la liste pour voir si elle attend encore. Sinon, et si personne d’autre ne l’a refusée, elle a maintenant ce que le foyer partage : fais-la suspendre sur le serveur avec « sudo vilicus member suspend ».",
  "additions.refused.in_doubt": "On ne sait pas encore si cette personne a été refusée. Reviens à la liste pour voir si elle attend encore. Sinon, et si aucune alerte ne dit qu’elle a été refusée, elle a maintenant ce que le foyer partage : fais-la suspendre sur le serveur avec « sudo vilicus member suspend ».",
  "additions.taken_over.done": "Tu réponds maintenant de cette personne, et le délai pour la refuser a recommencé.",
  "additions.taken_over.not_done": "Tu n’as pas repris cet ajout à ton compte. Reviens à la liste pour voir où il en est.",
  "additions.taken_over.in_doubt": "On ne sait pas encore si c’est fait. Reviens à la liste pour voir si cette personne attend encore, et où en est l’ajout.",
  "audit.title": "Ce que le journal d’audit dit de toi",
  "audit.explanation": "Vilicus note ce qui est fait avec lui, que ce soit fait ou refusé. Tu vois ici ce que tu as fait, ce qui a été fait pour toi ou en ton nom, et ce qui concerne toute l’instance. Ce qui concerne un autre membre n’est pas montré, ni ce que les autres ont fait dans les données du foyer, ni ce que Vilicus ne peut rattacher à personne.",
  "audit.locked": "Cela fait partie de tes données, qui sont verrouillées. Déverrouille-les sur la page d’accueil, puis reviens.",
  "audit.reading": "Vilicus lit le journal d’audit.",
  "audit.none": "Il n’y a rien sur toi dans le journal d’audit.",
  "audit.none_yet": "Rien sur toi dans la partie que Vilicus a lue. Il y a une partie plus ancienne.",
  "audit.earlier": "Voir ce qui précède",
  "audit.latest": "Relire la fin du journal",
  "audit.at": "Le {when:instant}",
  "audit.by": "Par : {who:text}",
  "audit.by.you": "Toi",
  "audit.by.at_host": "Quelqu’un sur le serveur, avec une phrase secrète tapée comme étant la tienne",
  "audit.by.itself": "Vilicus lui-même",
  "audit.by.administrator": "L’administrateur d’alors",
  "audit.by.somebody_else": "Quelqu’un d’autre qui a un compte",
  "audit.tier.0": "Cela ne fait que lire.",
  "audit.tier.1": "Cela peut être annulé.",
  "audit.tier.2": "Cela ne peut pas être annulé, ou touche quelqu’un à l’extérieur.",
  "audit.tier.H": "Seule une personne peut le faire, jamais un assistant.",
  "audit.done": "Fait",
  "audit.refused": "Refusé. Rien n’a été fait. Raison :",
  "audit.failed": "Échec. Raison :",
  "audit.unknown": "Vilicus ne sait pas si cela a été fait.",
  "audit.action.unknown": "Une action qui porte ce nom :",
  "audit.range": "Dans cette plage d’adresses :",
  "audit.parameters": "Empreinte des détails",
  "audit.parameters.explanation": "Le journal ne dit pas ce qui a été tapé ou choisi. Il en garde cette empreinte, dont on ne peut pas retrouver les détails sans une clé que seul Vilicus possède.",
  "audit.head.title": "L’empreinte de tout le journal",
  "audit.head.explanation": "Chaque ligne du journal est liée à la précédente, et cette empreinte les représente toutes, jusqu’à la dernière. Elle change à chaque nouvelle ligne, même avec celles que tu ne vois pas. La noter ne sert donc à rien : une empreinte plus récente est différente, et comparer les deux ne prouve rien.",
  "audit.head.information": "Elle est là pour information seulement. Tu n’as rien à en faire, et cette page ne vérifie pas le journal : Vilicus le fait tout seul, régulièrement.",
  "audit.sink.title": "Une copie ailleurs",
  "audit.sink.absent": "Aucun autre serveur ne garde une copie de la fin du journal. Si quelqu’un qui a la main sur ce serveur réécrivait le journal, cela pourrait passer inaperçu.",
  "audit.sink.not_yet": "Un autre serveur doit garder une copie de la fin du journal. Il n’a encore rien gardé.",
  "audit.sink.takes": "Un autre serveur garde une copie de la fin du journal. La dernière date du {when:instant}.",
  "audit.sink.takes_nothing": "Un autre serveur doit garder une copie de la fin du journal, mais il ne garde plus rien depuis le {when:instant}. L’administrateur peut s’en occuper.",
  "audit.by.Member": "Quelqu’un que Vilicus ne connaît pas",
  "audit.by.Cli": "Une commande sur le serveur",
  "audit.by.AiTask": "Un assistant",
  "audit.by.Plugin": "Une extension",
  "audit.by.Event": "Vilicus lui-même",
  "audit.by.Rule": "Une règle de la maison",
  "audit.by.Display": "Un écran du foyer",
  "audit.by.Adapter": "Un lien vers un appareil",
  "audit.by.Playbook": "Une procédure préparée",
  "audit.did.member.unlock": "Déverrouiller les données d’un membre",
  "audit.did.member.unlock_from_host": "Déverrouiller les données d’un membre sur le serveur",
  "audit.did.member.extend_unlock": "Changer jusqu’à quand les données restent déverrouillées",
  "audit.did.member.extend_unlock_from_host": "Changer sur le serveur jusqu’à quand les données restent déverrouillées",
  "audit.did.member.unlock_at_host": "Demander sur le serveur à déverrouiller les données d’un membre",
  "audit.did.member.find": "Chercher un membre par son nom",
  "audit.did.member.list": "Lister les membres",
  "audit.did.member.may_add_adult": "Demander si un adulte peut être ajouté",
  "audit.did.member.add_adult": "Commencer l’ajout d’un adulte",
  "audit.did.member.authorize_addition": "Autoriser l’ajout d’un adulte",
  "audit.did.member.cancel_addition": "Arrêter l’ajout d’un adulte",
  "audit.did.member.refuse_addition": "Refuser un adulte ajouté",
  "audit.did.member.take_over_addition": "Reprendre l’ajout d’un adulte à son compte",
  "audit.did.member.admitted": "Recevoir ce que le foyer partage",
  "audit.did.member.may_refuse_adult": "Demander qui peut être refusé",
  "audit.did.member.refuse_adult": "Commencer à refuser un adulte",
  "audit.did.member.authorize_refusal": "Autoriser le refus d’un adulte",
  "audit.did.member.sign_added_out": "Déconnecter l’adulte ajouté",
  "audit.did.member.added_signed_in": "Vérifier que l’adulte ajouté s’est connecté",
  "audit.did.member.lock": "Verrouiller les données d’un membre",
  "audit.did.member.suspend": "Suspendre un membre",
  "audit.did.member.unlock_ended": "Reverrouiller les données, car le temps était écoulé ou Vilicus devait le faire",
  "audit.did.member.recover": "Retrouver l’accès avec le secret de secours",
  "audit.did.member.login": "Se connecter",
  "audit.did.member.logout": "Se déconnecter",
  "audit.did.member.step_up": "Confirmer une action avec une clé d’accès",
  "audit.did.member.add_passkey": "Ajouter une clé d’accès",
  "audit.did.member.remove_passkey": "Retirer une clé d’accès",
  "audit.did.member.change_passphrase": "Changer la phrase secrète",
  "audit.did.member.destination": "Régler où un membre reçoit ses alertes",
  "audit.did.member.change_destination": "Demander à changer où un membre reçoit ses alertes",
  "audit.did.member.use_session": "Utiliser une session",
  "audit.did.member.prove_session": "Montrer avec une clé d’accès qui est là",
  "audit.did.member.enroll": "Ajouter un membre",
  "audit.did.member.enroll_from_host": "Ajouter le premier membre depuis le serveur",
  "audit.did.member.may_enroll_first": "Demander si le premier membre peut être ajouté",
  "audit.did.member.enroll_first": "Faire ajouter le premier membre",
  "audit.did.member.sign_first_out": "Déconnecter le premier membre",
  "audit.did.member.first_signed_in": "Demander si le premier membre s’est connecté",
  "audit.did.member.open_enrollment": "Commencer à ajouter un membre",
  "audit.did.member.add_device": "Ajouter un navigateur ou un appareil",
  "audit.did.member.open_pairing": "Apporter un code d’association dans un navigateur",
  "audit.did.member.add_device_from_host": "Associer un navigateur depuis le serveur",
  "audit.did.member.remove_device": "Retirer un navigateur ou un appareil",
  "audit.did.member.authorize_reenrollment": "Demander sur le serveur un jeton pour revenir",
  "audit.did.member.open_reenrollment": "Apporter le jeton pour revenir",
  "audit.did.member.reenroll": "Revenir avec une nouvelle clé d’accès",
  "audit.did.member.begin_reenrollment": "Donner un jeton à un membre qui a perdu toutes ses clés d’accès",
  "audit.did.member.reenrollment": "Regarder où en est un membre qui revient",
  "audit.did.member.end_reenrollment": "Mettre fin au retour d’un membre",
  "audit.did.device.pair": "Demander sur le serveur un code pour associer un navigateur",
  "audit.did.device.confirm_pairing": "Associer le navigateur qui a apporté le code",
  "audit.did.device.end_pairing": "Mettre fin à l’association d’un navigateur",
  "audit.did.device.to_check": "Chercher un navigateur associé qui n’est pas encore vérifié",
  "audit.did.device.sign_paired_out": "Déconnecter le navigateur associé",
  "audit.did.device.paired_signed_in": "Vérifier que le membre s’est connecté sur le navigateur associé",
  "audit.did.device.remove_paired": "Retirer le navigateur associé",
  "audit.did.bootstrap.open": "Ouvrir la configuration avec son code",
  "audit.did.bootstrap.name": "Choisir un nom pour l’instance",
  "audit.did.bootstrap.token": "Faire un code de configuration",
  "audit.did.bootstrap.restart": "Recommencer la configuration",
  "audit.did.bootstrap.finish": "Terminer la configuration sur le serveur",
  "audit.did.administrator.create": "Créer l’administrateur",
  "audit.did.administrator.open_recovery": "Ouvrir le retour de l’administrateur",
  "audit.did.administrator.recover": "Demander le retour de l’administrateur",
  "audit.did.administrator.recovered": "Le retour de l’administrateur",
  "audit.did.administrator.check_passkey": "Vérifier la clé d’accès de l’administrateur",
  "audit.did.administrator.code": "Montrer le code de secours de l’administrateur",
  "audit.did.administrator.code_kept": "Vérifier que le code de secours est bien noté",
  "audit.did.administrator.pass_over_check": "Continuer alors que la clé d’accès n’a pas pu être vérifiée",
  "audit.did.administrator.check_refused": "Dire que la clé d’accès n’est pas celle de l’administrateur",
  "audit.did.administrator.signed_in": "Demander si l’administrateur s’est connecté",
  "audit.did.administrator.pass_over_sign_in": "Continuer alors que l’administrateur n’a pas pu se connecter",
  "audit.did.administrator.destination": "Régler où l’administrateur reçoit ses alertes",
  "audit.did.administrator.change_destination": "Changer où l’administrateur reçoit ses alertes",
  "audit.did.administrator.replace_code": "Remplacer le code de secours de l’administrateur",
  "audit.did.administrator.enroll_member": "Autoriser un nouveau membre",
  "audit.did.backup.secret": "Faire le secret de sauvegarde",
  "audit.did.instance.create": "Créer l’instance",
  "audit.did.instance.name": "Donner son nom à l’instance",
  "audit.did.instance.status": "Demander comment va Vilicus",
  "audit.did.instance.set_audit_sink": "Mettre en place le puits d’audit distant",
  "audit.did.instance.remove_audit_sink": "Retirer le puits d’audit distant",
  "audit.did.instance.name_private_destination": "Désigner un serveur de la maison que Vilicus peut joindre",
  "audit.did.instance.remove_private_destination": "Retirer un serveur de la maison de la liste",
  "audit.did.instance.listen": "Changer où Vilicus est joignable",
  "audit.did.host.acknowledge_swap": "Accepter un swap qui n’est pas chiffré",
  "audit.did.clock.acknowledge_jump": "Confirmer l’heure du serveur",
  "audit.did.clock.acknowledge": "Confirmer l’heure depuis le serveur",
  "audit.did.kill_switch.trigger": "Arrêter tous les assistants et les plugins",
  "audit.did.kill_switch.resume": "Laisser les assistants et les plugins agir à nouveau",
  "audit.did.clock.state": "Demander l’état de l’horloge",
  "audit.did.audit.verify": "Vérifier le journal d’audit",
  "audit.did.audit.loss": "Demander si le journal d’audit a perdu des lignes",
  "audit.did.audit.acknowledge": "Prendre acte d’une perte dans le journal d’audit",
  "audit.did.audit.open_sink_records": "Lire la copie du puits d’audit",
  "audit.did.audit.compare_sink": "Comparer le journal d’audit avec la copie du puits",
  "audit.did.notification.send": "Une notification a été retenue, car il y en avait trop",
  "audit.did.socket.connect": "Se connecter au cœur de Vilicus",
  "audit.did.egress.connect": "Se connecter à un serveur extérieur",
  "audit.did.tool.list": "Demander quels outils existent",
  "audit.did.tool.call": "Utiliser un outil",
  "audit.did.tool.request": "Demander quelque chose que Vilicus n’a pas compris",
  "audit.did.plugin.state": "Utiliser ce qu’un plugin garde pour lui",
  "audit.did.events.replay": "Redonner un événement à un module",
  "sink.title": "Une copie de la fin du journal d’audit",
  "sink.explanation": "Quelqu’un qui a la main sur ce serveur pourrait écrire un autre journal d’audit. Un serveur ailleurs, le puits d’audit distant, reçoit la fin du journal tous les quarts d’heure, pour qu’un tel changement se voie après coup. Installe-le sur une machine que personne ne peut atteindre depuis celle-ci.",
  "sink.learns": "Qui s’en occupe apprend l’adresse d’où vient ta connexion, quand Vilicus tourne et quand il est sauvegardé. Ni ce que contient le journal, ni quand il se passe quelque chose.",
  "sink.key": "Seul ce Vilicus peut lire cette copie, avec ses clés. Vilicus ne fait pas encore de sauvegarde : si tu perds ce serveur, elle ne vaut plus rien.",
  "sink.none": "Il n’y en a pas encore : un journal réécrit par quelqu’un qui a la main sur ce serveur passerait inaperçu.",
  "sink.now": "Le puits actuel",
  "sink.since": "En place depuis le {when:instant}.",
  "sink.taken": "Il a dit avoir gardé un envoi pour la dernière fois le {when:instant}.",
  "sink.taken.none": "Il n’a encore gardé aucun envoi.",
  "sink.failing": "Il ne garde plus rien depuis le {when:instant}. Vilicus continue d’essayer.",
  "sink.url": "Adresse du puits",
  "sink.url.hint": "Elle commence par https:// et finit par un long chemin difficile à deviner. Si le serveur est à la maison, nomme-le d’abord parmi les serveurs du réseau de la maison.",
  "sink.set": "Envoyer là-bas",
  "sink.remove": "Retirer ce puits",
  "sink.back": "Revenir",
  "sink.confirm.set": "Vilicus enverra la fin de son journal d’audit à cette adresse, tous les quarts d’heure :",
  "sink.confirm.replaces": "S’il y a déjà un puits, il ne reçoit plus rien. Garde la copie qu’il a.",
  "sink.confirm.remove": "Plus rien n’est envoyé à ce serveur. Un changement du journal d’audit par quelqu’un qui a la main sur le serveur de Vilicus ne pourra plus se voir. Garde la copie qu’il a :",
  "alerts.list.title": "Alertes",
  "alerts.list.explanation": "Ce que Vilicus a à te dire, le plus récent en premier. Tu le vois ici, que tes données soient verrouillées ou non.",
  "alerts.list.seen_means": "Marquer une alerte comme vue ne vaut que pour toi. Ça ne change rien à ce dont elle parle, et ne règle rien.",
  "alerts.list.none": "Il n’y a aucune alerte pour toi.",
  "alerts.list.asking": "En attente de tes alertes.",
  "alerts.list.failed": "Tes alertes n’ont pas pu être lues. Il y en a peut-être que tu ne vois pas ici.",
  "alerts.list.old": "Ce qui suit n’est peut-être plus à jour.",
  "alerts.mark": "Marquer comme vue",
  "alerts.mark_all": "Marquer comme vues toutes celles d’ici",
  "alerts.seen": "Vue",
  "alerts.new": "Nouvelle",
  "alerts.security": "Sécurité",
  "alerts.raised": "Le {when:instant}",
  "alerts.raised.first": "Pour la première fois le {when:instant}",
  "alerts.over": "Terminé depuis le {when:instant}",
  "alerts.times": {
    by: "times",
    cases: {
      one: "C’est arrivé {times:number} fois.",
      many: "C’est arrivé {times:number} de fois.",
      other: "C’est arrivé {times:number} fois."
    }
  },
  "alerts.left_out": {
    by: "all",
    cases: {
      one: "{all:number} autre alerte que tu n’as pas vue ne tient pas ici. Marque comme vues celles que tu as lues, et elle viendra.",
      many: "{all:number} d’autres alertes que tu n’as pas vues ne tiennent pas ici. Marque comme vues celles que tu as lues, et elles viendront.",
      other: "{all:number} autres alertes que tu n’as pas vues ne tiennent pas ici. Marque comme vues celles que tu as lues, et elles viendront."
    }
  },
  "alerts.left_out.security": {
    by: "security",
    cases: {
      one: "{security:number} d’entre elles concerne la sécurité.",
      many: "{security:number} d’entre elles concernent la sécurité.",
      other: "{security:number} d’entre elles concernent la sécurité."
    }
  },
  "alerts.left_out.seen": {
    by: "seen",
    cases: {
      one: "{seen:number} alerte plus ancienne que tu as vue n’est pas montrée.",
      many: "{seen:number} d’alertes plus anciennes que tu as vues ne sont pas montrées.",
      other: "{seen:number} alertes plus anciennes que tu as vues ne sont pas montrées."
    }
  },
  "alerts.unseen": {
    by: "all",
    cases: {
      one: "{all:number} nouvelle alerte",
      many: "{all:number} de nouvelles alertes",
      other: "{all:number} nouvelles alertes"
    }
  },
  "alerts.unseen.security": {
    by: "all",
    cases: {
      one: "{all:number} nouvelle alerte, sur la sécurité",
      many: "{all:number} de nouvelles alertes, dont une au moins sur la sécurité",
      other: "{all:number} nouvelles alertes, dont une au moins sur la sécurité"
    }
  },
  "alerts.unread": "Alertes, pas encore lues",
  "alerts.show_new": {
    by: "all",
    cases: {
      one: "Afficher {all:number} alerte arrivée entre-temps",
      many: "Afficher {all:number} d’alertes arrivées entre-temps",
      other: "Afficher {all:number} alertes arrivées entre-temps"
    }
  },
  "alerts.waiting": "Ton entrée dans le foyer n’est pas encore confirmée, donc cette page ne montre que ce qui te concerne. Une notification peut arriver pour autre chose, que tu ne peux pas voir.",
  "alerts.own": "Ton compte en ce moment",
  "alerts.own.explanation": "S’il y en a plus que tu n’en connais, quelqu’un d’autre a peut-être un accès à ton compte.",
  "alerts.passkeys": {
    by: "count",
    cases: {
      one: "{count:number} clé d’accès",
      many: "{count:number} de clés d’accès",
      other: "{count:number} clés d’accès"
    }
  },
  "alerts.devices": {
    by: "count",
    cases: {
      one: "{count:number} navigateur associé",
      many: "{count:number} de navigateurs associés",
      other: "{count:number} navigateurs associés"
    }
  },
  "alerts.unknown": "Vilicus a une alerte que cette page ne connaît pas",
  "alerts.unknown.do": "La page est plus ancienne que le serveur. Recharge-la pour lire l’alerte.",
  "alert.field.member": "Membre",
  "alert.field.by": "Qui l’a fait",
  "alert.field.in_name_of": "Par quelqu’un sur le serveur, avec une phrase secrète tapée comme étant celle de",
  "alert.field.kept_passkeys": "Clés d’accès gardées, qui n’ouvrent plus rien : {count:number}",
  "alert.field.unpaired_devices": "Navigateurs qui ne sont plus associés : {count:number}",
  "alert.field.revoked_passkeys": "Clés d’accès qui ne marchent plus : {count:number}",
  "alert.field.revoked_devices": "Navigateurs qui ne sont plus associés, ou ont une nouvelle clé : {count:number}",
  "alert.field.passkeys_then": "Clés d’accès à ce moment-là : {count:number}",
  "alert.field.devices_then": "Navigateurs associés à ce moment-là, avec le nouveau : {count:number}",
  "alert.field.paired_then": "Navigateurs associés à ce moment-là : {count:number}",
  "alert.field.account": "Le compte de",
  "alert.field.not_as_asked": "Ce n’est pas ce qui avait été demandé.",
  "alert.field.public": "Avec une adresse qu’on peut joindre depuis internet.",
  "alert.field.not_public": "Sans adresse qu’on puisse joindre depuis internet.",
  "alert.field.overlay": "Aussi par un réseau superposé, comme Tailscale.",
  "alert.field.not_added": "Qui devait être ajouté",
  "alert.field.added": "Qui a été ajouté",
  "alert.field.refused": "Qui a été refusé",
  "alert.field.answered_by": "Qui répondait de cette personne",
  "alert.field.answered": "C’est l’adulte qui répondait de cette personne.",
  "alert.field.stuck_consumer": "Ce qui ne se termine pas",
  "alert.field.recipient": "Les notifications de",
  "alert.field.server": "Serveur, sous le nom tapé par l’administration",
  "alert.field.range": "Adresses qu’il peut avoir",
  "alert.field.replaced": "Jusque-là",
  "alert.field.module": "Partie de Vilicus",
  "alert.field.partition": "Les données de",
  "alert.field.consumer": "Ce qui ne l’a pas reçu",
  "alert.field.dead_letter": "Numéro de l’événement",
  "alert.field.socket": "Entrée du serveur",
  "alert.field.asked_at": "Demandé le {when:instant}",
  "alert.field.at": "Fait le {when:instant}",
  "alert.field.ends_at": "Il se termine le {when:instant}",
  "alert.field.available": "Libre : {size:number} Mo",
  "alert.field.required": "Nécessaire : {size:number} Mo",
  "alert.field.entries_before": "Entrées avant : {count:number}",
  "alert.field.entries_now": "Entrées maintenant : {count:number}",
  "alert.field.logs": "Journaux remplacés : {count:number}",
  "alert.field.passkeys": "Clés d’accès lors de l’ajout : {count:number}",
  "alert.field.devices": "Navigateurs associés lors de l’ajout : {count:number}",
  "alert.field.from_host": "L’ajout a commencé sur le serveur.",
  "alert.field.not_from_host": "L’ajout a commencé dans l’administration, dans un navigateur.",
  "alert.field.is_own": "L’un des délais concerne une chose que cette personne a demandée.",
  "alert.field.has_sink": "Le puits d’audit distant est sur ce serveur, et ne reçoit plus rien non plus.",
  "alert.who.named": "Sous le nom choisi par cette personne :",
  "alert.who.gone": "Quelqu’un qui n’est pas membre en ce moment",
  "alert.who.administrator": "L’administration",
  "alert.whose.household": "Tout le foyer",
  "alert.whose.home": "La maison",
  "alert.cause.clock_jump": "L’horloge du serveur a fait un saut.",
  "alert.cause.clock_behind": "L’horloge du serveur était en retard.",
  "alert.cause.delay_disagreement": "L’horloge du serveur et le temps que Vilicus a compté ne concordent pas.",
  "alert.change.passkey_added": "Une clé d’accès a été ajoutée.",
  "alert.change.passkey_removed": "Une clé d’accès a été retirée.",
  "alert.change.device_removed": "Un navigateur a été retiré, et n’ouvre plus Vilicus.",
  "alert.change.passphrase": "Les mots qui ouvrent les données ont été changés.",
  "alert.change.passphrase_and_keys": "Les mots qui ouvrent les données, les clés et le papier de secours ont été changés, car quelqu’un d’autre les connaissait peut-être.",
  "alert.change.destination": "Les alertes vont ailleurs.",
  "alert.adults.member_key_refused": "Les clés d’un membre n’ont pas passé une vérification",
  "alert.adults.member_key_refused.do": "Vilicus ne lui a pas donné accès aux données du foyer. Ce qui est gardé de ses clés a été changé ou abîmé. Demande à la personne qui s’occupe du serveur ce que dit le journal du serveur.",
  "alert.adults.wrappers_refused": "Le fichier des clés du foyer a été modifié",
  "alert.adults.wrappers_refused.do": "Ce n’est pas Vilicus qui a écrit ce qu’il contient, et il l’a refusé. Demande à la personne qui s’occupe du serveur qui a touché aux fichiers, et si une sauvegarde peut être remise.",
  "alert.adults.security_delays_suspended": "L’horloge du serveur n’est pas fiable",
  "alert.adults.security_delays_suspended.do": "Les délais qui protègent le foyer sont arrêtés jusqu’à ce que quelqu’un ait vérifié l’horloge. Tant que c’est le cas, un cadre en haut de chaque page permet à un adulte de le faire. Marquer cette alerte comme vue ne le fait pas.",
  "alert.adults.suspension_acknowledged": "Quelqu’un a confirmé l’horloge du serveur",
  "alert.adults.suspension_acknowledged.do": "Les délais qui protègent le foyer reprennent, chacun pour le temps qui lui reste. Si l’horloge était fausse à ce moment-là, dis-le aux autres et fais-la régler.",
  "alert.adults.wrappers_missing": "Le fichier des clés du foyer a disparu",
  "alert.adults.wrappers_missing.do": "Personne ne peut déverrouiller ses données tant qu’il n’est pas remis. Demande à la personne qui s’occupe du serveur de le remettre depuis une sauvegarde.",
  "alert.adults.passkey_counter": "Une clé d’accès a peut-être été copiée",
  "alert.adults.passkey_counter.do": "Vilicus l’a refusée, car son compteur n’a pas avancé. Si c’est la tienne, ne t’en sers plus : ajoutes-en une autre dans « Ton compte », retires-y celle-ci, et préviens la personne qui s’occupe du serveur.",
  "alert.adults.wrappers_unchecked": "Vilicus n’a pas pu savoir si les clés du foyer étaient à jour",
  "alert.adults.wrappers_unchecked.do": "Il venait d’avoir un nouveau fichier à lui : un ancien fichier de clés serait passé inaperçu jusqu’ici. Demande à la personne qui s’occupe du serveur si elle a remis quelque chose.",
  "alert.adults.wrapper_write_missing": "Le dernier changement des clés du foyer manque",
  "alert.adults.wrapper_write_missing.do": "Vilicus s’est arrêté juste avant de l’écrire, ou quelqu’un a remis un ancien fichier. Demande à la personne qui s’occupe du serveur lequel des deux s’est passé.",
  "alert.adults.core_db_behind": "Vilicus tourne avec une ancienne copie de son propre fichier",
  "alert.adults.core_db_behind.do": "Les délais et les alertes qu’il contient sont ceux de ce jour-là, et de plus récents manquent peut-être. Demande à la personne qui s’occupe du serveur si elle a remis une sauvegarde. Sinon, quelqu’un d’autre l’a fait.",
  "alert.adults.certificate_expiring": "Le certificat de Vilicus arrive à sa fin",
  "alert.adults.certificate_expiring.do": "Après ce jour, les navigateurs refuseront d’ouvrir Vilicus. Rappelle à la personne qui s’occupe du serveur de le renouveler.",
  "alert.adults.audit_chain_broken": "Le journal d’audit a été modifié ou abîmé",
  "alert.adults.audit_chain_broken.do": "Il dit qui a fait quoi dans Vilicus, et ce qu’il dit d’avant est peut-être faux. Tes données ne sont pas touchées. L’administration a la même alerte : demande ce qui s’est passé, et demande aussi à quelqu’un d’autre si la réponse ne te convainc pas.",
  "alert.adults.private_destination_named": "Vilicus peut maintenant joindre un serveur du réseau de la maison",
  "alert.adults.private_destination_named.do": "C’est l’administration qui l’a nommé. Si personne chez toi ne connaît ce serveur, demande pourquoi.",
  "alert.adults.member_enrolled": "Quelqu’un est maintenant membre du foyer",
  "alert.adults.member_enrolled.do": "Si tu ne connais pas cette personne, ou si on ne t’a rien dit, demande tout de suite à la personne qui s’occupe du serveur. Cette version ne sait pas encore retirer un membre.",
  "alert.adults.private_destination_removed": "Vilicus ne peut plus joindre un serveur du réseau de la maison",
  "alert.adults.private_destination_removed.do": "C’est l’administration qui l’a retiré. Si tes alertes passaient par ce serveur, plus aucune notification ne t’arrive, et tu ne les trouves plus qu’ici.",
  "alert.adults.audit_sink_set": "La fin du journal d’audit est maintenant copiée sur un autre serveur",
  "alert.adults.audit_sink_set.do": "C’est l’administration qui l’a mis en place. Un serveur d’avant ne reçoit plus rien. Si tu ne connais pas ce serveur, demande à qui il est.",
  "alert.adults.audit_sink_removed": "Le journal d’audit n’est plus copié sur un autre serveur",
  "alert.adults.audit_sink_removed.do": "C’est l’administration qui a retiré ce serveur. Quelqu’un qui a la main sur le serveur de Vilicus pourrait maintenant modifier le journal sans que ça se voie. Demande pourquoi.",
  "alert.adults.audit_sink_unreached": "Le serveur qui garde la copie du journal d’audit ne prend plus rien",
  "alert.adults.audit_sink_unreached.do": "Tant que ça dure, un changement du journal ne se verrait pas de là-bas. Demande à la personne qui s’occupe du serveur de regarder si ce serveur fonctionne.",
  "alert.adults.administrator_recovered": "L’administration de Vilicus a une nouvelle clé d’accès",
  "alert.adults.administrator_recovered.do": "Quelqu’un s’est servi du papier de secours de l’administration, et ce qu’elle avait avant ne marche plus. Ça n’ouvre rien de ce qui est à toi. Si personne chez toi ne l’a fait, quelqu’un a ce papier et la main sur le serveur : débranche le serveur du réseau avant de t’en resservir.",
  "alert.adults.admin_code_replacing": "L’administration a demandé un nouveau papier de secours",
  "alert.adults.admin_code_replacing.do": "Celui qui existe est peut-être perdu, ou lu par quelqu’un d’autre. Il reste valable jusqu’à ce que le serveur ait fait le suivant. Si personne chez toi ne l’a demandé, quelqu’un d’autre a le navigateur et la clé d’accès de l’administration : préviens tout de suite la personne qui s’occupe du serveur.",
  "alert.adults.administrator_unchecked": "Personne n’a vérifié à qui est la clé d’accès de l’administration",
  "alert.adults.administrator_unchecked.do": "Cette étape a été sautée sur le serveur : la clé est peut-être à quelqu’un d’autre. Demande à la personne qui s’occupe du serveur de faire vérifier : elle demande un autre papier de secours dans l’administration, puis lance « sudo vilicus bootstrap finish » sur le serveur.",
  "alert.adults.wrong_passphrases_at_host": "Quelqu’un a échoué plusieurs fois de suite, sur le serveur, à agir au nom d’un membre",
  "alert.adults.wrong_passphrases_at_host.do": "Si ce n’était pas ce membre, quelqu’un qui contrôle le serveur essaie de deviner ce qui déverrouille ses données. Cherche qui c’est.",
  "alert.adults.adult_added": "Un autre adulte a été ajouté au foyer",
  "alert.adults.adult_added.do": "Cette personne n’a encore aucune donnée du foyer. Chaque adulte peut la refuser, pendant un jour au moins : sous « Adultes ajoutés », ou sur le serveur avec « sudo vilicus member veto ». Si personne ne t’en a parlé, demande au membre au nom de qui c’est fait. Si ce n’est pas lui, quelqu’un peut agir à sa place sur le serveur : refuse la nouvelle personne, coupe le serveur du réseau et cherche qui.",
  "alert.adults.addition_ended": "Finalement, quelqu’un n’a pas été ajouté au foyer",
  "alert.adults.addition_ended.do": "Le délai était passé, les données du membre qui faisait l’ajout ont été verrouillées, ou Vilicus s’est arrêté. Pour faire cet ajout quand même, il faut recommencer sur le serveur.",
  "alert.adults.adult_admitted": "Un adulte ajouté est admis dans le foyer",
  "alert.adults.adult_admitted.do": "Personne ne l’a refusé à temps. Cet adulte a ce que le foyer partage dès qu’il déverrouille à nouveau. S’il ne doit pas l’avoir, fais-le suspendre sur le serveur avec « sudo vilicus member suspend ».",
  "alert.adults.addition_taken_over": "Un adulte a repris un ajout à son compte",
  "alert.adults.addition_taken_over.do": "Depuis une suspension, aucun adulte ne répondait de cette personne. Le délai pour la refuser a recommencé : « Adultes ajoutés » dit jusqu’à quand.",
  "alert.adults.adult_refused": "Une personne ajoutée au foyer a été refusée",
  "alert.adults.adult_refused.do": "Elle ne peut plus se connecter et n’a rien reçu de ce que le foyer partage. Ce qu’elle a enregistré est perdu. Pour l’ajouter quand même, il faut recommencer sur le serveur. Si personne ne t’en a parlé, demande à l’adulte nommé ici si c’était bien lui.",
  "alert.adults.member_suspended": "Un membre est suspendu",
  "alert.adults.member_suspended.do": "Ses sessions sont terminées partout, et ce membre ne peut plus entrer avant la fin de la suspension, que cette version ne sait pas encore lever. Aucune de ses données n’est perdue. Une personne que ce membre a ajoutée attend qu’un autre adulte reprenne l’ajout à son compte, sous « Adultes ajoutés ». Si personne ne t’en a parlé, demande au membre au nom de qui c’est fait : quelqu’un d’autre l’a peut-être fait sur le serveur.",
  "alert.adults.exposure_changing": "L’endroit d’où on peut joindre Vilicus va changer",
  "alert.adults.exposure_changing.do": "Une autre alerte dit ensuite d’où on peut le joindre. Si elle ne vient pas, ou si personne ne t’a parlé de ce changement, demande qui a accès au serveur.",
  "alert.adults.exposure_changed": "L’endroit d’où on peut joindre Vilicus a changé",
  "alert.adults.exposure_changed.do": "Si personne ne t’en a parlé, demande qui a accès au serveur.",
  "alert.adults.exposure_unknown": "Vilicus ne sait pas d’où on peut le joindre",
  "alert.adults.exposure_unknown.do": "Quelqu’un a changé ce réglage sur le serveur. La page de connexion est peut-être visible depuis internet. « sudo vilicus status » sur le serveur regarde à nouveau. Si personne ne t’en a parlé, demande qui a accès au serveur.",
  "alert.adults.device_paired": "Un navigateur a été associé à un membre sur le serveur",
  "alert.adults.device_paired.do": "Avec ce navigateur et une clé d’accès du membre, on entre à sa place. Si c’est ton compte et que ce n’était pas toi, ou si le membre n’en sait rien, demande qui a accès au serveur. Un adulte peut y suspendre le membre.",
  "alert.adults.member_reenrolled": "Un membre qui avait perdu ses clés d’accès est revenu, depuis le serveur",
  "alert.adults.member_reenrolled.do": "Cette personne a créé une nouvelle clé d’accès, avec un jeton du serveur. Si c’est ton compte et que ce n’était pas toi, ou si le membre n’en sait rien, quelqu’un d’autre peut entrer à sa place : suspends le membre sur le serveur, et demande qui y a accès.",
  "alert.adults.account_changed": "Un compte a été changé",
  "alert.adults.account_changed.do": "Si c’est le tien et que ce n’était pas toi, ou s’il y a une clé d’accès ou un navigateur de plus que ceux que tu connais, quelqu’un d’autre est entré à ta place : regarde « Ton compte » et retire la clé d’accès et le navigateur qui ne sont pas à toi. Si c’est le compte de quelqu’un d’autre, demande à cette personne si c’était bien elle. Un adulte peut suspendre un membre sur le serveur.",
  "alert.adults.kill_switch_triggered": "Tous les assistants et les plugins ont été arrêtés",
  "alert.adults.kill_switch_triggered.do": "Ce que chacun avait déverrouillé a été verrouillé en même temps : déverrouille-le comme d’habitude. Ils restent arrêtés jusqu’à ce qu’un adulte les laisse agir à nouveau, depuis l’avis sur chaque page. Demande d’abord pourquoi ils ont été arrêtés.",
  "alert.adults.kill_switch_lifted": "Un adulte a laissé les assistants et les plugins agir à nouveau",
  "alert.adults.kill_switch_lifted.do": "Il faut pour cela la clé d’accès de cet adulte. Si ce n’était pas lui, arrête tout encore une fois, et regarde avec lui qui peut utiliser ses appareils.",
  "alert.administrator.migration_failed": "Un fichier n’a pas pu passer à la nouvelle version",
  "alert.administrator.migration_failed.do": "Le fichier est gardé tel quel, et cette partie de Vilicus ne tourne pas pour ces données. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.newer_than_code": "Un fichier est plus récent que cette version de Vilicus",
  "alert.administrator.newer_than_code.do": "Cette partie de Vilicus ne tourne pas pour ces données. Une version plus ancienne a-t-elle été installée ? Remets la plus récente.",
  "alert.administrator.dead_letter": "Une partie de Vilicus n’a pas réussi à traiter un événement",
  "alert.administrator.dead_letter.do": "Vilicus garde l’événement à part, et les suivants passent. Cette version ne sait pas encore le renvoyer. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.module_faulted": "Une partie de Vilicus a échoué et est arrêtée",
  "alert.administrator.module_faulted.do": "Ce qu’elle était en train de faire a été annulé, et elle ne fait plus rien pour ces données. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.event_expired": "Un événement a attendu trop longtemps",
  "alert.administrator.event_expired.do": "La partie de Vilicus qui devait le recevoir n’était pas là à temps. L’événement est gardé à part, et cette version ne sait pas encore le renvoyer. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.no_space_to_migrate": "Le disque du serveur est trop plein",
  "alert.administrator.no_space_to_migrate.do": "Un fichier n’a pas pu passer à la nouvelle version, et il est gardé tel quel. Libère de la place sur le disque : Vilicus réessaie au prochain déverrouillage.",
  "alert.administrator.file_not_served": "Un fichier n’a pas pu être ouvert",
  "alert.administrator.file_not_served.do": "Rien de ce qu’il contient n’est montré avant le prochain déverrouillage, où Vilicus réessaie. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.malformed_outbox_row": "Un événement dans un fichier n’a pas pu être lu",
  "alert.administrator.malformed_outbox_row.do": "Vilicus l’a laissé de côté, et les suivants passent. Le fichier est peut-être abîmé. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.link_refused": "Un lien entre deux parties de Vilicus a été refusé",
  "alert.administrator.link_refused.do": "Il ne menait à rien qui existe, et n’a pas été gardé. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.consumer_stuck": "Une partie de Vilicus ne se termine pas",
  "alert.administrator.consumer_stuck.do": "Elle ne sert plus ces données avant un redémarrage de Vilicus : « sudo systemctl restart vilicus.target ».",
  "alert.administrator.clocks_moved": "L’horloge du serveur a bougé",
  "alert.administrator.clocks_moved.do": "Aucun délai n’était en cours, donc rien n’est arrêté. Vérifie que le serveur règle son horloge tout seul.",
  "alert.administrator.core_db_opened_late": "Vilicus n’a pu ouvrir son propre fichier qu’un moment après son démarrage",
  "alert.administrator.core_db_opened_late.do": "Jusque-là, aucun délai n’a avancé et aucune alerte n’est partie. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.intruder_refused": "Un programme a essayé de parler à Vilicus à la place d’un autre",
  "alert.administrator.intruder_refused.do": "Vilicus l’a refusé. Aucun programme du serveur ne devrait faire ça. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.socket_stuck": "Un programme du serveur empêche Vilicus de répondre aux autres",
  "alert.administrator.socket_stuck.do": "Arrête ce programme. Si ça ne suffit pas, redémarre Vilicus : « sudo systemctl restart vilicus.target ». Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.egress_proxy_away": "Vilicus ne peut pas joindre le réseau",
  "alert.administrator.egress_proxy_away.do": "Tant que ça dure, il n’envoie pas de notification, entre autres. Son journal dit pourquoi : « sudo journalctl -u vilicus-egress ».",
  "alert.administrator.audit_writer_away": "Le journal d’audit ne prend plus d’entrée",
  "alert.administrator.audit_writer_away.do": "Tant que ça dure, Vilicus refuse ce qui ne peut pas être annulé, et garde les entrées du reste de côté. Son journal dit pourquoi : « sudo journalctl -u vilicus-audit ».",
  "alert.administrator.audit_spool_full": "Il n’y a presque plus de place pour les entrées du journal d’audit",
  "alert.administrator.audit_spool_full.do": "Le journal n’en prend plus, et celles qui attendent remplissent la place. Vilicus refuse de plus en plus de choses tant que ce n’est pas réglé. Son journal dit pourquoi : « sudo journalctl -u vilicus-audit ».",
  "alert.administrator.audit_spool_altered": "Quelqu’un a modifié une entrée qui attendait le journal d’audit",
  "alert.administrator.audit_spool_altered.do": "Elle manque maintenant dans le journal. Seul quelqu’un qui a la main sur le serveur peut faire ça. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.audit_entry_lost": "Il manque peut-être une entrée dans le journal d’audit",
  "alert.administrator.audit_entry_lost.do": "Quelque chose a été fait ou refusé, et le journal ne l’a peut-être pas. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.audit_entry_refused": "Une entrée ne sera pas dans le journal d’audit",
  "alert.administrator.audit_entry_refused.do": "Le journal en a une autre à sa place, ou elle n’est plus lisible. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.audit_log_replaced": "Un autre journal d’audit a pris la place du dernier",
  "alert.administrator.audit_log_replaced.do": "Si tu as commencé un nouveau journal, c’est normal. Sinon, cherche l’ancien dans tes sauvegardes. L’alerte revient chaque jour tant que tu n’as pas lancé « sudo vilicus audit acknowledge » sur le serveur. La marquer comme vue ne le fait pas.",
  "alert.administrator.audit_end_lost": "Le journal d’audit a perdu ses dernières entrées",
  "alert.administrator.audit_end_lost.do": "Sa fin a été coupée, une ancienne copie a été remise, ou le fichier est abîmé. Si tu ne l’as pas voulu, garde une copie du journal, et cherche le dernier entier dans tes sauvegardes. L’alerte revient chaque jour tant que tu n’as pas lancé « sudo vilicus audit acknowledge » sur le serveur. La marquer comme vue ne le fait pas.",
  "alert.administrator.audit_end_unchecked": "Vilicus ne sait pas si le journal d’audit a encore sa fin",
  "alert.administrator.audit_end_unchecked.do": "Si elle a été coupée, ça ne se voit pas pour l’instant. Sur le serveur, lance « sudo vilicus audit verify ».",
  "alert.administrator.audit_chain_broken": "Le journal d’audit a été modifié ou abîmé",
  "alert.administrator.audit_chain_broken.do": "Garde une copie du journal tel qu’il est, et cherche ce qui l’a changé. Sur le serveur, « sudo vilicus status » dit à quel endroit, et « sudo vilicus audit verify » le vérifie de nouveau. Les adultes ont aussi cette alerte.",
  "alert.administrator.audit_chain_unchecked": "Le journal d’audit n’a pas été vérifié depuis deux semaines",
  "alert.administrator.audit_chain_unchecked.do": "Chaque vérification échoue, donc un changement ne se verrait pas. Sur le serveur, lance « sudo vilicus audit verify ».",
  "alert.administrator.member_enrolled": "Le foyer a son premier membre",
  "alert.administrator.member_enrolled.do": "Si ce n’est ni toi ni quelqu’un que tu as laissé faire, quelqu’un d’autre a l’administration ou la main sur le serveur, et rien dans ce foyer n’est à toi seulement. Arrête Vilicus avec « sudo systemctl stop vilicus.target », et cherche qui c’est avant de tout refaire.",
  "alert.administrator.household_unknown": "Les fichiers de Vilicus ne vont pas ensemble",
  "alert.administrator.household_unknown.do": "L’un est plus ancien que les autres, ou ils viennent de deux installations. Aucun membre ne peut se connecter. Rien n’est perdu : remets ensemble tous les fichiers d’une même sauvegarde, puis lance « sudo systemctl restart vilicus.target ».",
  "alert.administrator.gateway_socket_missing": "Vilicus n’a pu répondre à personne sur le réseau",
  "alert.administrator.gateway_socket_missing.do": "Si ça recommence, lance « sudo systemctl restart vilicus.target » sur le serveur. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
  "alert.administrator.certificate_expiring": "Le certificat de Vilicus arrive à sa fin",
  "alert.administrator.certificate_expiring.do": "Après ce jour, les navigateurs refuseront d’ouvrir Vilicus. Mets-en un renouvelé à sa place sur le serveur.",
  "alert.administrator.notifications_held": "Il y a eu trop de notifications en une heure",
  "alert.administrator.notifications_held.do": "Vilicus en a retenu. La prochaine parlera de tout ce qui attend, et aucune alerte n’est perdue : chacune est sur cette page, dans le compte concerné.",
  "alert.administrator.administrator_unchecked": "Personne n’a vérifié que la clé d’accès de l’administration est la tienne",
  "alert.administrator.administrator_unchecked.do": "Cette étape a été sautée sur le serveur : la clé est peut-être à quelqu’un d’autre. Demande un autre papier de secours depuis l’accueil, puis lance « sudo vilicus bootstrap finish » sur le serveur, avec une fenêtre privée ouverte.",
  "alert.administrator.account_changed": "Ton compte a été changé",
  "alert.administrator.account_changed.do": "Si c’était toi, il n’y a rien à faire. Sinon, ou s’il y a une clé d’accès ou un navigateur de plus que ceux que tu connais, quelqu’un d’autre est entré à ta place. Regarde « Ton compte », retire la clé d’accès qui n’est pas à toi, et préviens tout de suite la personne qui s’occupe du serveur.",
  "alert.administrator.alerts_dropped": "Il y avait trop d’alertes pour toutes les garder",
  "alert.administrator.alerts_dropped.do": "Certaines, qui ne concernaient pas la sécurité, ont disparu et ne sont pas montrées ici. Le journal du serveur en dit plus : « sudo journalctl -u vilicus-core ».",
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
  "error.setup.code_mistyped": "Ce n’est pas un code de configuration : un caractère est faux, manque ou est en trop. Compare-le avec celui que montre le serveur.",
  "error.setup.code_refused": "Ce n’est pas le code que Vilicus attend. Sur le serveur, « sudo vilicus status » montre le bon.",
  "error.setup.code_expired": "Ce code n’est plus valable. Sur le serveur, « sudo vilicus bootstrap token » t’en donne un nouveau.",
  "error.setup.code_used": "Ce code a déjà servi, et chacun ne sert qu’une fois. Sur le serveur, « sudo vilicus bootstrap token » t’en donne un nouveau. Si quelqu’un d’autre s’est servi de celui-ci, cela ferme aussi la configuration ouverte avec.",
  "error.setup.too_many_tries": "Trop d’essais sont venus de l’adresse de cet appareil. Attends une demi-minute, puis réessaie. Si ce n’était pas toi, ouvre cette page sur un appareil du même réseau que le serveur, ou sur le serveur lui-même, à l’adresse https://127.0.0.1:8444",
  "error.setup.session_ended": "Ce navigateur n’a plus la configuration : il a attendu trop longtemps, ou un nouveau code a été créé. Sur le serveur, « sudo vilicus bootstrap token » t’en donne un nouveau. Recharge ensuite cette page.",
  "error.setup.secret_not_copied": "Un de ces groupes ne correspond pas au secret. Compare ton papier avec le secret, et corrige le papier.",
  "error.setup.secret_over": "Le secret de ton papier ne sert plus à rien : Vilicus a redémarré, ou n’a pas pu le garder. Raye-le, et recommence avec un nouveau.",
  "error.setup.from_outside": "Tant que Vilicus n’a pas d’administrateur, il ne répond qu’au réseau du foyer, et ton proxy inverse dit que cet appareil vient d’internet. Si l’appareil est chez toi, c’est que ta box le fait sortir puis rentrer. Sur le serveur, le README du paquet, dans /usr/share/doc/vilicus, dit quoi faire.",
  "error.setup.name_refused": "Ce n’est pas un nom entier. Il lui faut un point, comme dans home.example.org, et ni port ni chemin.",
  "error.setup.name_is_address": "C’est une adresse en chiffres, et il faut un nom pour les clés d’accès.",
  "error.setup.name_not_reached": "Vilicus n’a pas pu établir que ce navigateur l’a joint à ce nom. Recharge cette page et vérifie à nouveau.",
  "error.login.refused": "Vilicus n’accepte pas cette clé d’accès. Essaies-en une autre, ou demande à la personne qui administre Vilicus.",
  "error.passkey.changed": "Cette clé d’accès a changé depuis son enregistrement, et Vilicus ne l’accepte plus. Connecte-toi avec une autre, puis enregistre celle-ci à nouveau. Si tu n’en as pas d’autre, demande à la personne qui administre Vilicus.",
  "error.login.expired": "Cela a pris trop de temps, ou cet essai a déjà servi. Connecte-toi à nouveau.",
  "error.login.unchecked": "Personne ne se connecte ici avant la vérification sur le serveur. Continue là-bas, et connecte-toi quand il le dit. Si la commande y a été interrompue, l’administrateur du serveur doit relancer la même.",
  "error.check.of_member": "C’est la clé d’accès d’un membre du foyer, pas celle de l’administrateur. Si les deux sont à toi, réessaie avec celle de l’administrateur. Si tu n’as que celle-ci, arrête-toi là.",
  "error.check.passkey_copied": "C’est bien la clé d’accès de l’administrateur, mais son compteur est revenu en arrière : il en existe peut-être une copie, donc elle n’est pas acceptée. Si tu as le code de secours de l’administrateur, reviens avec lui sur le serveur. Sinon, recommence l’installation.",
  "error.check.not_awaited": "Ta clé d’accès est la bonne, mais le serveur n’attend aucun nombre. Lance la commande sur le serveur, puis utilise ta clé d’accès ici quand elle demande le nombre.",
  "error.registration.expired": "Cela a pris trop de temps, ou cet essai a déjà servi. Recommence.",
  "error.registration.refused": "Vilicus ne peut pas prendre cette clé d’accès. Essaie avec un autre appareil.",
  "error.session.ended": "Ta session est terminée. Connecte-toi à nouveau.",
  "error.session.unproven": "Vilicus te redemande ta clé d’accès. Ouvre Vilicus dans un autre onglet pour la donner, puis reviens et réessaie. Ce qui est sur cette page y reste.",
  "error.request.unsigned": "Ce navigateur n’a pas signé ce qu’il a envoyé. Reconnecte-toi.",
  "error.request.refused": "Vilicus n’a pas reconnu ce navigateur. Reconnecte-toi : cela met aussi fin à la session qu’il avait, si quelqu’un l’a copiée.",
  "error.request.replayed": "Ce navigateur et Vilicus ne savent plus où en était ta session. Cela arrive quand les données du navigateur viennent d’une sauvegarde. Reconnecte-toi.",
  "error.session.renewed": "Ta session a changé entre-temps. Rien n’a été fait. Réessaie.",
  "error.member.name": "Vilicus ne peut pas afficher ce nom. Prends-en un de 1 à 40 caractères, et pas un code.",
  "error.pairing.code_mistyped": "Ce n’est pas un code d’association. Compare-le avec celui que montre le serveur.",
  "error.pairing.code_refused": "Vilicus n’accepte pas ce code d’association. Le serveur en donne un nouveau.",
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
  "error.instance.admin_only": "Seule la personne qui administre Vilicus peut faire cela.",
  "error.push.host": "Ce n’est pas un nom de serveur, ou pas un port. Un nom ressemble à push.example.org, et un port est un nombre de 1 à 65535.",
  "error.push.topic": "Vilicus ne peut pas utiliser ce sujet. Recharge cette page pour en avoir un autre.",
  "error.push.token": "Ce n’est pas un jeton d’accès. Copie-le à nouveau, sans espace.",
  "error.push.guessable": "Quelqu’un pourrait deviner ce sujet. Recharge cette page pour en avoir un autre.",
  "error.push.too_many": "Vilicus a envoyé beaucoup de tests depuis une heure. Attends un peu, puis envoies-en un autre.",
  "error.push.not_sent": "Le test n’est pas parti. Le nom du serveur est peut-être faux, ou son certificat. Un serveur à la maison doit d’abord être nommé. Ou Vilicus vient de démarrer. Vérifie cela, puis envoies-en un autre.",
  "error.push.over": "Ce test est terminé. Envoies-en un autre.",
  "error.push.reference": "Ce ne sont pas les lettres et chiffres du dernier test. Regarde la notification la plus récente.",
  "error.private_destination.host": "Ce n’est pas le nom d’un serveur. Écris un nom comme push.home.arpa, sans https:// et pas une adresse.",
  "error.private_destination.port": "Ce n’est pas un port. C’est un nombre de 1 à 65535.",
  "error.private_destination.range": "Ce n’est pas une plage d’un réseau de maison. Écris sa première adresse et sa longueur, comme 192.168.1.0/24. Elle est dans 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 ou fc00::/7.",
  "error.private_destination.too_many": "Il y a trop de serveurs dans la liste. Retires-en un qui ne sert plus.",
  "error.private_destination.unknown": "Ce serveur n’est plus dans la liste. Recharge la page.",
  "error.unlock.passphrase": "Cette phrase secrète ne déverrouille pas tes données. Relis ce que tu as tapé. Le prochain essai doit attendre : une seconde d’abord, plus longtemps à chaque fois, et jusqu’à cinq minutes.",
  "error.unlock.tries_used": "La phrase secrète était fausse trop de fois de suite. Montre avec ta clé d’accès que c’est toi, et tu pourras réessayer.",
  "error.unlock.too_soon": "La dernière phrase secrète était fausse, donc le prochain essai doit attendre, jusqu’à cinq minutes. Réessaie plus tard.",
  "error.unlock.in_flight": "Tes données sont déjà en train d’être déverrouillées, dans un autre onglet ou navigateur. Réessaie dans un instant.",
  "error.unlock.locked_meanwhile": "Tes données ont été verrouillées pendant que tu les déverrouillais, et le restent. Déverrouille-les à nouveau si tu veux.",
  "error.unlock.window": "Tes données peuvent rester déverrouillées un jour au plus. Choisis une durée plus courte.",
  "error.unlock.keys_refused": "Les clés sur le serveur ne sont pas celles que Vilicus a écrites. Tes données restent verrouillées, quelle que soit la phrase secrète, et chaque adulte en est averti. Demande à la personne qui administre Vilicus.",
  "error.setup.other_household": "Les fichiers du serveur ont un foyer que Vilicus ne connaît pas. Personne ne peut être ajouté avant que tous les fichiers d’une même sauvegarde soient remis en place.",
  "error.member_addition.over": "Cette personne n’attend plus : quelqu’un l’a refusée, ou a repris son ajout à son compte.",
  "error.member_addition.admitted": "Cette personne a été admise entre-temps et a ce que le foyer partage. Si elle ne doit pas l’avoir, fais-la suspendre sur le serveur avec « sudo vilicus member suspend ».",
  "error.kill_switch.not_kept": "Tout est arrêté, mais le serveur n’a pas pu l’enregistrer : cela tient jusqu’au prochain redémarrage de Vilicus, et personne n’a été prévenu. Essaie encore une fois.",
  "error.kill_switch.changed": "Cela a changé entre-temps. Regarde à nouveau.",
  "error.kill_switch.not_theirs": "Seul un adulte peut laisser les assistants agir à nouveau. Demande à l’un d’eux.",
  "error.clock.not_suspended": "Il n’y a plus rien à confirmer au sujet de l’horloge.",
  "error.clock.moved_again": "L’horloge a encore bougé, ou Vilicus a redémarré. Regarde l’heure à nouveau, puis confirme.",
  "error.clock.not_theirs": "Tu ne peux pas le confirmer toi-même. Demande à un autre adulte.",
  "error.audit_sink.url": "Vilicus ne peut rien envoyer à cette adresse. C’est https://, le nom d’un serveur, son port si ce n’est pas 443, et un chemin fait de lettres sans accent, de chiffres, de tirets, de points et de barres obliques.",
  "error.audit_sink.unknown": "Ce puits n’est plus en place. Recharge la page.",
  "error.passphrase.unchanged": "C’est la phrase secrète que tu as déjà. Choisis-en une autre.",
  "error.unlock.needed": "Tes données doivent être déverrouillées pour cela. Déverrouille-les, et recommence.",
  "error.passkey.last": "C’est ta seule clé d’accès. Ajoutes-en d’abord une autre.",
  "error.passkey.confirms_itself": "Tu as confirmé avec la clé d’accès que tu veux retirer. Recommence, et confirme avec une autre : c’est elle qui reste, elle doit donc fonctionner.",
  "error.passphrase.not_admitted": "Tu ne peux changer ta phrase secrète que quand tu as ce que le foyer partage. « Adultes ajoutés » dit où ça en est. Rien n’a changé.",
  "error.passphrase.no_room": "Le serveur n’a pas assez de place sur son disque pour changer tes clés. Rien n’a changé. Préviens la personne qui s’en occupe.",
  "error.account.being_checked": "Ta clé d’accès, ou ce navigateur, doit encore être vérifiée sur le serveur. Termine d’abord cela là-bas, puis reviens.",
  "error.audit_log.unread": "Vilicus n’a pas pu lire son journal d’audit à l’instant. Cela ne veut pas dire qu’il est vide. Réessaie dans un moment.",
  "error.audit_log.in_flight": "Le journal d’audit est déjà en train d’être lu pour toi, dans un autre onglet ou navigateur. Réessaie dans un instant.",
  "error.audit_log.locked": "Tes données sont verrouillées, et ce que le journal d’audit dit de toi aussi. Déverrouille-les sur la page d’accueil.",
  "error.audit_log.page_over": "Vilicus ne sait plus où tu en étais dans le journal. Relis la fin du journal.",
  "error.passphrase.too_long": "Ta phrase secrète est trop longue.",
  "error.passphrase.character": "Ta phrase secrète contient un caractère difficile à retaper. Retire-le.",
  "error.passphrase.combining_marks": "Une lettre de ta phrase secrète porte trop d’accents. Retires-en quelques-uns.",
  "error.passphrase.too_short": "Ta phrase secrète est trop courte. Laisse le hasard choisir : cinq mots d’un dictionnaire ouvert sans regarder, ou 16 caractères.",
  "error.passphrase.too_guessable": "Ta phrase secrète est trop facile à deviner. Laisse le hasard choisir : cinq mots d’un dictionnaire ouvert sans regarder, ou 16 caractères."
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
function unsignedTextKey({ why }) {
  switch (why) {
    case "not_paired":
      return "device.not_paired.explanation";
    case "no_storage":
      return "device.no_storage.explanation";
    case "no_session":
      return "error.session.ended";
    case "other_session":
      return "device.other_session.explanation";
    case "busy":
      return "device.busy.explanation";
    case "too_old":
      return "device.too_old.explanation";
  }
}
var otherAccountKey = ({ given }) => given === "member" ? "passkey.of_member" : "passkey.of_administration";
var isMessageKey = (key) => Object.hasOwn(en, key);
function isErrorKey(key) {
  return key.startsWith("error.") && isMessageKey(key);
}

// src/confirmation.ts
function endOf({ title, isOpen }) {
  if (isOpen) {
    return null;
  }
  return title === "confirm.done" ? "done" : title === "confirm.in_doubt" ? "in_doubt" : "not_done";
}
var waiting = {
  title: "confirm.waiting",
  explanation: "confirm.waiting.explanation",
  isOpen: true
};
var unreadable = {
  title: "confirm.unreadable",
  explanation: "confirm.unreadable.explanation",
  isOpen: false
};
function confirmationView(outcome) {
  switch (outcome.kind) {
    case "answered":
      return { title: "confirm.done", explanation: "confirm.done.explanation", isOpen: false };
    case "refused": {
      const explanation = errorTextKey(outcome.error);
      switch (outcome.error.retry_class) {
        case "retryable":
          return { title: "confirm.not_done", explanation, isOpen: true };
        case "not_retryable":
          switch (outcome.error.code) {
            // The one refusal of what was done all the same.
            case "step_up.unrecorded":
              return { title: "confirm.done", explanation, isOpen: false };
            // An earlier answer was lost, and nobody here knows what it said.
            case "step_up.used":
              return { title: "confirm.in_doubt", explanation, isOpen: false };
            default:
              return { title: "confirm.not_done", explanation, isOpen: false };
          }
        default:
          return { title: "confirm.in_doubt", explanation, isOpen: false };
      }
    }
    case "no_answer":
      return { title: "confirm.in_doubt", explanation: "error.unknown_outcome", isOpen: false };
    case "unsigned":
      return { title: "confirm.not_done", explanation: unsignedTextKey(outcome), isOpen: outcome.why === "busy" };
    case "other_account":
      return { title: "confirm.not_done", explanation: otherAccountKey(outcome), isOpen: true };
    case "not_given":
      return { title: "confirm.not_done", explanation: "passkey.not_given", isOpen: true };
    case "other_address":
      return { title: "confirm.not_done", explanation: "passkey.other_address", isOpen: false };
    case "no_passkeys":
      return { title: "confirm.not_done", explanation: "passkey.none", isOpen: false };
  }
}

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
  /* It is as short as a title, and read as one. */
  label {
    hyphens: manual;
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
  /* What a member can do instead of what the page is there for. */
  button.other {
    border-color: var(--quiet);
    background: transparent;
    color: var(--ink);
  }
  h1:focus {
    outline: none;
  }
  button:focus-visible {
    outline: 0.1875rem solid var(--focus);
    outline-offset: 0.1875rem;
  }
`;

// src/foreign.ts
var APART = /(\p{RGI_Emoji})|[[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Cn}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u{2800}]--[\n]]/gv;
function piecesOf(value) {
  const pieces = [];
  let plain = "";
  let end = 0;
  for (const found of value.matchAll(APART)) {
    plain += value.slice(end, found.index);
    end = found.index + found[0].length;
    if (found[1] !== void 0) {
      plain += found[1];
      continue;
    }
    if (plain !== "") {
      pieces.push({ shown: plain, isMark: false });
      plain = "";
    }
    const code = found[0].codePointAt(0);
    pieces.push({ shown: `U+${code.toString(16).toUpperCase().padStart(4, "0")}`, isMark: true });
  }
  plain += value.slice(end);
  return plain === "" ? pieces : [...pieces, { shown: plain, isMark: false }];
}
var ForeignText = class extends Component {
  static properties = {
    foreign: { attribute: false }
  };
  static styles = i`
    /* What piles up on a letter ends with the block. */
    :host {
      display: block;
      overflow: hidden;
      margin: 0 0 0.75rem;
      padding: 0.5rem 0.75rem;
      border: 1px solid var(--line);
      border-radius: 0.375rem;
      background: var(--surface);
      /* A hyphen here would read as one of the text. */
      hyphens: none;
      overflow-wrap: anywhere;
    }
    bdi {
      white-space: pre-wrap;
    }
    .mark {
      margin-inline: 0.125rem;
      padding-inline: 0.25rem;
      border: 1px solid currentColor;
      border-radius: 0.25rem;
      color: var(--accent-text);
      font-size: 0.8125em;
      unicode-bidi: isolate;
    }
    .quiet {
      color: var(--quiet);
    }
  `;
  render() {
    if (this.foreign === void 0) {
      return A;
    }
    const { foreign } = this.foreign;
    if (foreign === "") {
      return b2`<span class="quiet">${text("text.empty")}</span>`;
    }
    return b2`<bdi>${piecesOf(foreign).map(
      ({ shown, isMark }) => isMark ? b2`<span class="mark">${text("text.foreign", { words: shown })}</span>` : text("text.foreign", { words: shown })
    )}</bdi>`;
  }
};
customElements.define("vilicus-foreign-text", ForeignText);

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
    const encoded = (bytes) => base64UrlFromBytes(new Uint8Array(bytes));
    return {
      kind: "given",
      assertion: {
        credential_id: encoded(credential.rawId),
        client_data: encoded(clientDataJSON),
        authenticator_data: encoded(authenticatorData),
        signature: encoded(signature),
        user_handle: encoded(userHandle)
      }
    };
  } catch (error) {
    const isOfAddress = error instanceof DOMException && error.name === "SecurityError";
    return { kind: isOfAddress ? "other_address" : "not_given" };
  }
}
var otherOf = (assertion, owner, devices) => {
  const given = owner === "member" ? "administrator" : "member";
  return assertion.user_handle === deviceOf(devices, given)?.userHandle ? { kind: "other_account", given } : null;
};
async function otherThanSession(assertion) {
  const [session, own] = [await ownSession(), await ownDevices()];
  return session !== null && own.kind === "read" ? otherOf(assertion, session.owner, own.devices) : null;
}
var deviceOf = ({ administrator, member }, owner) => owner === "member" ? member : administrator;
async function signIn(owner) {
  const own = await ownDevices();
  if (own.kind === "unsigned") {
    return own;
  }
  const device = deviceOf(own.devices, owner);
  if (device === void 0) {
    return { kind: "unsigned", why: "not_paired" };
  }
  const begun = await read(routes.loginChallenge, isLoginChallenge);
  if (begun.kind !== "answered") {
    return begun;
  }
  const given = await assertionFor(begun.answer);
  if (given.kind !== "given") {
    return given;
  }
  const other = otherOf(given.assertion, owner, own.devices);
  if (other !== null) {
    return other;
  }
  const nonce = await read(routes.deviceNonce, isDeviceNonce, device.id);
  if (nonce.kind !== "answered") {
    return nonce;
  }
  const { token } = begun.answer;
  try {
    const login = { token, assertion: given.assertion, device: await proofFor(owner, nonce.answer) };
    const opened2 = await openSession(
      () => change(routes.login, login, isLoggedIn),
      (outcome) => outcome.kind === "answered" ? outcome.answer.session : null,
      owner
    );
    return opened2.kind === "answered" ? { ...opened2, answer: opened2.answer.state } : opened2;
  } catch {
    return { kind: "unsigned", why: "no_storage" };
  }
}
async function checkPasskey() {
  const own = await ownDevices();
  if (own.kind === "read" && (own.devices.administrator ?? own.devices.member) !== void 0) {
    return { kind: "known_browser" };
  }
  const begun = await read(routes.checkChallenge, isLoginChallenge);
  if (begun.kind !== "answered") {
    return begun;
  }
  const given = await assertionFor(begun.answer);
  if (given.kind !== "given") {
    return given;
  }
  return change(routes.checkPasskey, { token: begun.answer.token, assertion: given.assertion }, isCheckNumber);
}
var algorithms = { es256: -7, rs256: -257 };
async function madeBy(asked, label, held = [], signal = null) {
  const credential = await navigator.credentials.create({
    ...signal && { signal },
    publicKey: {
      challenge: bytesFromBase64Url(asked.challenge),
      rp: { id: asked.rp_id, name: "Vilicus" },
      user: {
        id: bytesFromBase64Url(asked.user_handle),
        name: label,
        displayName: label
      },
      pubKeyCredParams: asked.algorithms.map(({ kind }) => ({ type: "public-key", alg: algorithms[kind] })),
      excludeCredentials: held.map((id) => ({ type: "public-key", id: bytesFromBase64Url(id) })),
      timeout: asked.timeout_seconds * 1e3,
      attestation: "none",
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" }
    }
  });
  return credential instanceof PublicKeyCredential && credential.response instanceof AuthenticatorAttestationResponse ? { id: credential.rawId, response: credential.response } : { kind: "not_given" };
}
var isCalled = (error, called) => error instanceof DOMException && error.name === called;
var whyNone = (error) => ({ kind: isCalled(error, "SecurityError") ? "other_address" : "not_given" });
async function created(asked, label) {
  try {
    const made = await madeBy(asked, label);
    return "kind" in made ? made : made.response;
  } catch (error) {
    return whyNone(error);
  }
}
async function makeAnother(ofWhom, signal) {
  if (typeof PublicKeyCredential === "undefined") {
    return { outcome: { kind: "no_passkeys" } };
  }
  const begun = await read(routes.beginPasskey, isAnotherPasskey);
  if (begun.kind !== "answered") {
    return { outcome: begun };
  }
  const asked = begun.answer;
  const host = asked.rp_id;
  const label = ofWhom === void 0 ? text("passkey.name.administration", { host }) : text("passkey.name.member", { name: ofWhom, host });
  let passkey;
  try {
    passkey = await madeBy(asked, label, asked.held, signal);
  } catch (error) {
    return { outcome: isCalled(error, "InvalidStateError") ? { kind: "held" } : whyNone(error) };
  }
  if ("kind" in passkey) {
    return { outcome: passkey };
  }
  const { id, response } = passkey;
  const encoded = (bytes) => base64UrlFromBytes(new Uint8Array(bytes));
  const made = {
    registration: asked.registration,
    client_data: encoded(response.clientDataJSON),
    attestation_object: encoded(response.attestationObject)
  };
  return { outcome: await change(routes.addPasskey, made, isStepUpPrompt), credential: encoded(id) };
}
async function makePasskey(owner, begin, nameIn) {
  if (typeof PublicKeyCredential === "undefined") {
    return { kind: "no_passkeys" };
  }
  const refused = await keepsAnything();
  if (refused !== null) {
    return refused;
  }
  const begun = await begin();
  if (begun.kind !== "answered") {
    return begun;
  }
  const { registration, device: id, user_handle: userHandle } = begun.answer;
  const passkey = await created(begun.answer, nameIn(begun.answer));
  if ("kind" in passkey) {
    return passkey;
  }
  const device = await newDevice(bytesFromBase64Url(registration));
  const encoded = (bytes) => base64UrlFromBytes(new Uint8Array(bytes));
  return {
    kind: "made",
    passkey: {
      registration,
      client_data: encoded(passkey.clientDataJSON),
      attestation_object: encoded(passkey.attestationObject),
      device_key: device.key,
      device_proof: device.proof
    },
    keep: async () => {
      try {
        await device.keep(owner, { id, userHandle, isUnsettled: owner === "member" });
        return true;
      } catch {
        return false;
      }
    }
  };
}
var makeOfAdministration = (route) => makePasskey("administrator", () => read(route, isNewPasskey), ({ rp_id }) => text("passkey.name.administration", { host: rp_id }));
async function makeAdministrator() {
  const first = await makeOfAdministration(routes.beginAdministrator);
  if (first.kind !== "made") {
    return first;
  }
  return await first.keep() ? change(routes.makeAdministrator, first.passkey, isSetupEnd) : { kind: "unsigned", why: "no_storage" };
}
var isSettled = (outcome) => outcome.kind === "answered" || outcome.kind === "refused" && !/^(gateway|core)\./.test(outcome.error.code);
async function comeBack(before) {
  const next = before ?? await makeOfAdministration(routes.beginRecovery);
  if (next.kind !== "made") {
    return next;
  }
  const send = () => change(routes.recover, next.passkey, isRecoveryStep);
  let stored = await send();
  const isInDoubt2 = stored.kind === "no_answer" || stored.kind === "refused" && stored.error.retry_class === "unknown_outcome";
  if (isInDoubt2) {
    stored = await send();
  }
  if (isInDoubt2 || before !== null) {
    if (stored.kind === "refused" && stored.error.code === "setup.session_ended") {
      return { kind: "unsettled", made: next, why: "over" };
    }
    if (!isSettled(stored)) {
      return { kind: "unsettled", made: next, why: "no_answer" };
    }
  }
  return stored.kind === "answered" && !await next.keep() ? { kind: "unsigned", why: "no_storage" } : stored;
}
async function beginMember() {
  let session = null;
  const given = await makePasskey(
    "member",
    async () => {
      const begun = await read(routes.beginMemberPasskey, isNewPasskey);
      session = await ownSession();
      return begun;
    },
    (asked) => text("passkey.name.member", { name: asked.name ?? "", host: asked.rp_id })
  );
  if (given.kind !== "made") {
    return given;
  }
  const keep = async () => {
    const now = await ownSession();
    if (now?.owner !== "administrator" || now.id !== session?.id) {
      return { kind: "unsigned", why: "other_session" };
    }
    return await given.keep() ? null : { kind: "unsigned", why: "no_storage" };
  };
  const opened2 = await changeSession(routes.openEnrollment, given.passkey, isLoggedIn, "member", keep);
  return opened2.kind === "answered" ? { ...opened2, answer: opened2.answer.state } : opened2;
}
async function makeComingBack(called) {
  if (typeof PublicKeyCredential === "undefined") {
    return { kind: "no_passkeys" };
  }
  const refused = await keepsAnything();
  if (refused !== null) {
    return refused;
  }
  const begun = await read(routes.beginReenrollmentPasskey, isReenrollmentPasskey);
  if (begun.kind !== "answered") {
    return begun;
  }
  const { asked, device: id } = begun.answer;
  const { registration, user_handle: userHandle, rp_id: host } = asked;
  const own = await ownDevices();
  if (own.kind === "unsigned") {
    return own;
  }
  if (own.devices.member !== void 0 && own.devices.member.userHandle !== userHandle) {
    return { kind: "other_member" };
  }
  let passkey;
  try {
    passkey = await madeBy(asked, text("passkey.name.member", { name: called, host }), asked.held);
  } catch (error) {
    return isCalled(error, "InvalidStateError") ? { kind: "held" } : whyNone(error);
  }
  if ("kind" in passkey) {
    return passkey;
  }
  const { response } = passkey;
  const device = await newDevice(bytesFromBase64Url(registration));
  const encoded = (bytes) => base64UrlFromBytes(new Uint8Array(bytes));
  const made = {
    registration,
    client_data: encoded(response.clientDataJSON),
    attestation_object: encoded(response.attestationObject),
    device_key: device.key,
    device_proof: device.proof
  };
  const noStorage = { kind: "unsigned", why: "no_storage" };
  try {
    return await inTurn(async () => {
      await forgetComingBack();
      const taken = await change(routes.takeReenrollmentPasskey, made, isReenrollment);
      if (taken.kind === "answered") {
        await device.keepComingBack({ id, userHandle });
      }
      return taken;
    });
  } catch {
    return noStorage;
  }
}
async function enrollFromHost(shown) {
  const found = {};
  const made = await makePasskey(
    "member",
    async () => {
      const begun = await read(routes.beginHostEnrollment, isNewPasskey);
      if (begun.kind !== "answered" || begun.answer.name === void 0 || begun.answer.name === shown) {
        return begun;
      }
      found.other = { kind: "other_name", name: begun.answer.name, secondsLeft: begun.answer.seconds_left };
      return { kind: "not_given" };
    },
    (asked) => text("passkey.name.member", { name: asked.name ?? "", host: asked.rp_id })
  );
  if (found.other !== void 0) {
    return found.other;
  }
  if (made.kind !== "made") {
    return made;
  }
  const noStorage = { kind: "unsigned", why: "no_storage" };
  try {
    const opened2 = await openSession(
      async () => {
        const answer = await change(routes.enrollFromHost, made.passkey, isLoggedIn);
        return answer.kind !== "answered" || await made.keep() ? answer : noStorage;
      },
      (outcome) => outcome.kind === "answered" ? outcome.answer.session : null,
      "member"
    );
    return opened2.kind === "answered" ? { ...opened2, answer: opened2.answer.state } : opened2;
  } catch {
    return noStorage;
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
  const other = await otherThanSession(given.assertion);
  if (other !== null) {
    return other;
  }
  const proof = { token: begun.answer.token, assertion: given.assertion };
  const proven = await change(routes.prove, proof, isSessionState);
  return proven.kind === "no_answer" ? read(routes.session, isSessionState) : proven;
}
async function confirmWithPasskey(asked, signal) {
  const hash = await crypto.subtle.digest("SHA-256", bytesFromBase64Url(asked.request));
  const given = await assertionFor(asked, { signal });
  if (signal.aborted) {
    return null;
  }
  if (given.kind !== "given") {
    return given;
  }
  const other = await otherThanSession(given.assertion);
  if (other !== null) {
    return other;
  }
  const stepUp = {
    request_id: asked.request_id,
    request_hash: base64UrlFromBytes(new Uint8Array(hash)),
    assertion: given.assertion
  };
  const callId = newCallId();
  const first = await change(routes.stepUp, stepUp, isStepUpResult, callId);
  if (first.kind !== "no_answer") {
    return first;
  }
  const again = await change(routes.stepUp, stepUp, isStepUpResult, callId);
  return again.kind === "answered" || again.kind === "refused" && saysWhatBecame(again.error.code) ? again : first;
}
var saysWhatBecame = (code) => code === "passkey.changed" || code.startsWith("step_up.") && code !== "step_up.unknown";

// src/confirm.ts
var Confirm = class extends Component {
  static properties = {
    asked: { attribute: false },
    reading: { state: true },
    shown: { state: true },
    trying: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
    `
  ];
  /** The prompt that `reading` is of. */
  taken;
  constructor() {
    super();
    this.reading = null;
    this.shown = waiting;
    this.trying = null;
  }
  /**
   * Says what an end means for whoever confirmed. An action whose description is wrong, or harmful, once it was not done
   * has a text of its own for each end.
   */
  describeEnd(what, _end) {
    return this.describe(what);
  }
  willUpdate(changed) {
    if (!changed.has("asked")) {
      return;
    }
    if (this.trying === null) {
      this.showAsked();
    } else {
      this.trying.abort();
    }
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.trying?.abort();
  }
  /** Has what is asked now on the screen. */
  showAsked = () => {
    const { asked } = this;
    this.taken = asked;
    const isAsked = asked !== void 0;
    this.reading = isAsked ? readingOf(asked, this.actionName, (parameters) => this.understand(parameters)) : null;
    this.shown = isAsked && this.reading === null ? unreadable : waiting;
  };
  goOn = async () => {
    this.showAsked();
    await this.focusTitle();
  };
  /** Has a reader begin at the title. */
  async focusTitle() {
    await this.updateComplete;
    this.renderRoot.querySelector("h1")?.focus();
  }
  ask = async () => {
    const { reading } = this;
    if (reading === null || this.trying !== null) {
      return;
    }
    const trying = new AbortController();
    this.trying = trying;
    const outcome = await confirmWithPasskey(reading.given, trying.signal);
    this.trying = null;
    if (outcome === null) {
      this.showAsked();
      return;
    }
    this.shown = confirmationView(outcome);
    await this.focusTitle();
    if (outcome.kind === "answered") {
      this.dispatchEvent(new Event("confirmed"));
    } else if (!this.shown.isOpen) {
      this.dispatchEvent(new Event("over"));
    }
  };
  described({ what }) {
    const end = endOf(this.shown);
    return end === null ? this.describe(what) : this.describeEnd(what, end);
  }
  render() {
    const { title, explanation, isOpen } = this.shown;
    return b2`
      <div role="status">
        <h1 tabindex="-1">${text(title)}</h1>
        <p>${text(this.trying !== null ? "passkey.asking" : explanation)}</p>
      </div>
      ${this.reading === null ? A : this.described(this.reading)}
      ${this.reading !== null && isOpen ? b2`<button type="button" @click=${this.ask}>${text("action.confirm")}</button>` : A}
      ${this.trying === null && this.asked !== void 0 && this.asked !== this.taken ? b2`<button type="button" @click=${this.goOn}>${text("action.next")}</button>` : A}
    `;
  }
};

// src/clock-notice.ts
var MINUTE_MS = 6e4;
var HOUR_MS = 60 * MINUTE_MS;
var DAY_MS = 24 * HOUR_MS;
var ConfirmClock = class extends Confirm {
  actionName = "clock.acknowledge_jump";
  understand(parameters) {
    const field = fieldsOf(parameters, ["suspension", "last_doubt", "now", "own_delay"]);
    const [now, isOwn] = [field("now"), field("own_delay")];
    if (typeof now !== "bigint" || typeof isOwn !== "boolean") {
      throw new RangeError("no time");
    }
    return { now: new Date(Number(now)), isOwn };
  }
  describe({ now, isOwn }) {
    return b2`<p>${text("clock.confirm", { when: now })}</p>
      <p>${text("clock.confirm.goes_on")}</p>
      ${isOwn ? b2`<p>${text("clock.confirm.own")}</p>` : A}
      <p>${text("clock.confirm.told")}</p>`;
  }
};
customElements.define("vilicus-confirm-clock", ConfirmClock);
var TICK_MS = 5e3;
function causeOf({ cause, before, after }) {
  switch (cause) {
    case "clock_jump":
      return before !== void 0 && new Date(after) > new Date(before) ? "clock.cause.clock_jump.ahead" : "clock.cause.clock_jump";
    case "clock_behind":
      return "clock.cause.clock_behind";
    case "delay_disagreement":
      return "clock.cause.delay_disagreement";
  }
}
function heldOf(kind) {
  switch (kind) {
    case "adult_veto":
    case "adult_veto_cap":
      return "clock.held.adult_veto";
    case "recovery_wait":
    case "recovery_cap":
      return "clock.held.recovery_wait";
    default:
      return "clock.held.other";
  }
}
var ClockNotice = class extends Component {
  static properties = {
    isAdmin: { attribute: false },
    told: { state: true },
    asked: { state: true },
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
      section {
        margin: 0 0 2rem;
        padding: 1rem;
        border: 0.125rem solid var(--accent);
        border-radius: 0.375rem;
        background: var(--surface);
      }
      h2 {
        margin: 0 0 0.75rem;
        font-size: 1.25rem;
        line-height: 1.3;
        overflow-wrap: anywhere;
      }
      ul {
        margin: 0 0 0.75rem;
        padding-inline-start: 1.25rem;
      }
      .wrong {
        color: var(--accent-text);
      }
    `
  ];
  stopListening;
  gone = new AbortController();
  next;
  constructor() {
    super();
    this.isAdmin = false;
    this.told = null;
    this.asked = null;
    this.error = null;
    this.isTrying = false;
  }
  connectedCallback() {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(({ everything }) => {
      if (everything) {
        void this.readIt();
      }
    });
    void this.readIt();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.stopListening?.();
    clearTimeout(this.next);
    this.gone.abort();
  }
  /** A confirmation goes, finished or not, once another suspension came after the one that it is of. */
  willUpdate() {
    const suspended = this.told?.answer.suspended;
    if (this.asked !== null && suspended !== void 0 && suspended.suspension !== this.asked.suspension) {
      this.asked = null;
      this.error = null;
    }
  }
  /** Where no answer comes, what is on the screen stays: the next notice has it read again. */
  async readIt() {
    const outcome = await readAgain(this.gone.signal, routes.clock, isClockStatus);
    if (outcome.kind === "answered") {
      this.told = { answer: outcome.answer, at: performance.now() };
      this.tick();
    }
  }
  /** Has the times go on for as long as they are shown. */
  tick = () => {
    clearTimeout(this.next);
    if (this.told?.answer.suspended !== void 0 && this.isConnected) {
      this.requestUpdate();
      this.next = setTimeout(this.tick, TICK_MS);
    }
  };
  begin = async ({ suspension, last_doubt }) => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    const outcome = await change(routes.acknowledgeClock, { suspension, last_doubt }, isStepUpPrompt);
    this.error = null;
    switch (outcome.kind) {
      case "answered":
        this.asked = { stepUp: outcome.answer, suspension };
        break;
      case "refused":
        this.error = errorTextKey(outcome.error);
        await this.readIt();
        break;
      case "unsigned":
        this.error = unsignedTextKey(outcome);
        break;
      case "no_answer":
        this.error = "error.retryable";
    }
    this.isTrying = false;
  };
  goBack = async () => {
    this.asked = null;
    this.error = null;
    await this.readIt();
  };
  render() {
    const { asked } = this;
    const suspended = this.told?.answer.suspended;
    return b2`
      <div role="status">
        ${suspended === void 0 || asked !== null ? A : b2`<h2>${text("clock.title")}</h2>
              <p>${text(causeOf(suspended))}</p>`}
      </div>
      ${asked === null ? A : b2`<section>
            <vilicus-confirm-clock .asked=${asked.stepUp}></vilicus-confirm-clock>
            <button type="button" @click=${this.goBack}>${text("sink.back")}</button>
          </section>`}
      ${this.told === null || suspended === void 0 || asked !== null ? A : this.shown(this.told, suspended)}
    `;
  }
  shown({ answer, at }, suspended) {
    const now = new Date(new Date(answer.now).getTime() + performance.now() - at);
    const here = /* @__PURE__ */ new Date();
    const isApart = Math.abs(now.getTime() - here.getTime()) > MINUTE_MS;
    return b2`<section>
      ${suspended.before === void 0 ? A : this.moved(suspended, new Date(suspended.before))}
      ${suspended.delays.length === 0 ? b2`<p>${text("clock.held.none")}</p>` : b2`<p>${text("clock.held")}</p>
            <ul>
              ${[...new Set(suspended.delays.map(heldOf))].map((held) => b2`<li>${text(held)}</li>`)}
            </ul>`}
      ${suspended.is_own && suspended.may_acknowledge ? b2`<p>${text("clock.own")}</p>` : A}
      <p><strong>${text("clock.now", { when: now })}</strong></p>
      <p>${text("clock.here", { when: here })}</p>
      ${isApart ? b2`<p class="wrong">${text("clock.differ")}</p>` : A}
      <p>${text("clock.compare")}</p>
      ${this.error === null ? A : b2`<p class="wrong">${text(this.error)}</p>`}
      ${suspended.may_acknowledge ? b2`<button type="button" ?disabled=${this.isTrying} @click=${() => this.begin(suspended)}>
            ${text("clock.check")}
          </button>` : b2`<p>${text(this.isAdmin ? "clock.not_yours.admin" : "clock.not_yours")}</p>
            ${this.isAdmin ? b2`<p><code>${text("clock.command")}</code></p>` : A}`}
    </section>`;
  }
  /** How long `time` is, in the largest unit of which there are two. */
  lengthOf(time) {
    if (time >= 2 * DAY_MS) {
      return b2`${text("clock.days", { days: Math.round(time / DAY_MS) })}`;
    }
    if (time >= 2 * HOUR_MS) {
      return b2`${text("clock.hours", { hours: Math.round(time / HOUR_MS) })}`;
    }
    return b2`${text("clock.minutes", { minutes: Math.round(time / MINUTE_MS) })}`;
  }
  /** How the clock moved. How far is said only of what the server measured. */
  moved({ after, is_measured: isMeasured }, from) {
    const to = new Date(after);
    if (!isMeasured) {
      return b2`<p>${text("clock.before.last", { when: from })} ${text("clock.after", { when: to })}</p>
        <p>${text("clock.not_measured")}</p>`;
    }
    const by = Math.abs(to.getTime() - from.getTime());
    if (by < MINUTE_MS) {
      return b2`<p>${text("clock.restored")}</p>`;
    }
    return b2`<p>
      ${text("clock.before", { when: from })} ${text("clock.after", { when: to })} ${this.lengthOf(by)}
    </p>`;
  }
};
customElements.define("vilicus-clock-notice", ClockNotice);

// src/account-notice.ts
var TEXTS = {
  no_destination: { title: "notice.no_destination", button: "notice.no_destination.go" },
  one_passkey: { title: "notice.one_passkey", button: "notice.one_passkey.go" }
};
var whyAnotherPasskey = (isAdmin) => isAdmin ? "notice.one_passkey.why.administrator" : "notice.one_passkey.why";
var AccountNotices = class extends Component {
  static properties = {
    notices: { attribute: false },
    isAdmin: { attribute: false }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
      section {
        margin: 0 0 2rem;
        padding: 1rem;
        border: 0.125rem solid var(--accent);
        border-radius: 0.375rem;
        background: var(--surface);
      }
      h2 {
        margin: 0 0 0.75rem;
        font-size: 1.25rem;
        line-height: 1.3;
        overflow-wrap: anywhere;
      }
    `
  ];
  constructor() {
    super();
    this.notices = [];
    this.isAdmin = false;
  }
  toProfile = () => {
    this.dispatchEvent(new Event("going"));
  };
  render() {
    const [notice] = this.notices;
    return b2`<div role="status">${notice === void 0 ? A : this.shown(notice)}</div>`;
  }
  shown({ kind }) {
    const { title, button } = TEXTS[kind];
    const why = kind === "one_passkey" ? whyAnotherPasskey(this.isAdmin) : "notice.no_destination.why";
    return b2`<section>
      <h2>${text(title)}</h2>
      <p>${text(why)}</p>
      <button type="button" class="other" @click=${this.toProfile}>${text(button)}</button>
    </section>`;
  }
};
customElements.define("vilicus-account-notice", AccountNotices);

// src/instance.ts
var asking = {
  title: "instance.asking",
  explanation: "instance.asking.explanation",
  again: "never"
};
var notSetUp = {
  title: "instance.not_set_up",
  explanation: "instance.not_set_up.explanation",
  again: "by_itself"
};
var AGAIN_MS = 1e4;
var SILENCE_MS2 = 500;
function viewOf(outcome) {
  if (outcome.kind !== "answered") {
    return unavailable(outcome);
  }
  return outcome.answer.bootstrap_complete ? null : notSetUp;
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

// src/session.ts
var signedOut = {
  title: "session.signed_out",
  explanation: "session.signed_out.explanation",
  again: "when_seen",
  offer: "sign_in",
  language: "of_browser"
};
function signedIn(state) {
  const { member: own, account, proof_minutes, setup, enrollment, enrollment_seconds_left: left, notices } = state;
  if (account.kind === "member") {
    const member = account.value;
    const spoken = isLanguage(member.language) ? member.language : "of_browser";
    const view2 = enrollment ? enrollmentView(enrollment) : memberView(member, proof_minutes);
    return { ...view2, member, own, notices, language: spoken, ...left !== void 0 && { overAt: Date.now() + left * 1e3 } };
  }
  const view = setup ? stepView(setup, proof_minutes) : { title: "session.signed_in", explanation: "session.signed_in.explanation", again: "when_seen", offer: "administers", proofMinutes: proof_minutes };
  return { ...view, own, notices, language: "of_browser" };
}
function memberView({ unlocked_minutes, has_household }, proofMinutes) {
  const advice = has_household ? {} : { advice: "member.no_household" };
  const view = { again: "when_seen", proofMinutes, ...advice };
  return unlocked_minutes === void 0 ? { ...view, title: "member.locked", explanation: "member.locked.explanation", offer: "unlock" } : {
    ...view,
    title: "session.signed_in",
    explanation: "member.unlocked",
    offer: "unlocked",
    unlockedUntil: new Date(Date.now() + unlocked_minutes * 6e4)
  };
}
function enrollmentView(step) {
  switch (step.kind) {
    case "passphrase":
      return { title: "enroll.passphrase", explanation: "enroll.passphrase.explanation", again: "never", offer: "enroll_passphrase" };
    case "recovery_secret":
      return { title: "enroll.secret", explanation: "enroll.secret.explanation", again: "never", offer: "enroll_secret" };
    case "destination": {
      const { server } = step.value;
      return {
        title: "enroll.destination",
        explanation: "enroll.destination.explanation",
        again: "never",
        offer: "enroll_destination",
        ...server && { server }
      };
    }
  }
}
var newMember = {
  title: "enroll.begin",
  explanation: "enroll.begin.explanation",
  again: "never",
  offer: "enroll"
};
function stepView(step, proofMinutes) {
  switch (step.kind) {
    case "server": {
      const { number, has_code } = step.value;
      return number === void 0 ? { title: "setup.server", explanation: has_code ? "recovery.server.explanation" : "setup.server.explanation", again: "by_itself", offer: "setup_server" } : { title: "setup.number", explanation: "setup.number.explanation", again: "by_itself", offer: "setup_server", number };
    }
    case "signed_in":
      return { title: "setup.server", explanation: "setup.signed_in.explanation", again: "by_itself", offer: "setup_server" };
    case "destination":
      return {
        title: "setup.destination",
        explanation: "setup.destination.explanation",
        // What is typed does not go when the member comes back from the app.
        again: "never",
        offer: "setup_destination"
      };
    case "backup_secret":
      return { title: "setup.secret", explanation: "setup.secret.explanation", again: "never", offer: "setup_secret" };
    case "destination_again":
      return {
        title: "setup.destination_again",
        explanation: "setup.destination_again.explanation",
        again: "never",
        offer: "destination_again"
      };
    case "first_member":
      return {
        title: "setup.finished",
        explanation: "setup.finished.explanation",
        again: "when_seen",
        offer: "finished",
        proofMinutes,
        advice: "setup.second_passkey"
      };
    case "other_household":
      return {
        title: "setup.other_household",
        explanation: "setup.other_household.explanation",
        again: "when_seen",
        offer: "administers",
        proofMinutes
      };
  }
}
var otherDestination = {
  title: "setup.destination",
  explanation: "alerts.change.explanation",
  again: "never",
  offer: "change_destination"
};
var replaceCode = {
  title: "replace.title",
  explanation: "replace.explanation",
  again: "never",
  offer: "replace_code"
};
var unproven = {
  title: "session.unproven",
  explanation: "session.unproven.explanation",
  again: "when_seen",
  offer: "prove"
};
var triesUsed = { ...unproven, explanation: "error.unlock.tries_used" };
function unsignedView({ why }) {
  switch (why) {
    case "not_paired":
      return { title: "device.not_paired", explanation: "device.not_paired.explanation", again: "when_seen", language: "of_browser" };
    case "no_storage":
      return { title: "device.no_storage", explanation: "device.no_storage.explanation", again: "when_seen" };
    case "no_session":
      return signedOut;
    case "other_session":
      return { title: "device.other_session", explanation: "device.other_session.explanation", again: "on_demand" };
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
          return { title: "device.not_paired", explanation: "error.device.refused", again: "when_seen", language: "of_browser" };
        default:
          return { ...failed, explanation: errorTextKey(outcome.error), offer: "sign_in" };
      }
    case "other_account":
      return {
        ...failed,
        explanation: otherAccountKey(outcome),
        offer: "sign_in"
      };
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
    case "other_account":
      return { ...unproven, explanation: otherAccountKey(outcome) };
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

// src/setup.ts
var codeNeeded = {
  title: "setup.code_needed",
  explanation: "setup.code_needed.explanation",
  again: "when_seen",
  offer: "setup_code"
};
var nameNeeded = {
  title: "setup.name_needed",
  explanation: "setup.name_needed.explanation",
  again: "when_seen",
  offer: "setup_name"
};
var otherName = { ...nameNeeded, again: "never" };
var adminNeeded = {
  title: "setup.admin_needed",
  explanation: "setup.admin_needed.explanation",
  again: "when_seen",
  offer: "setup_admin"
};
var administratorMade = {
  title: "setup.admin_made",
  explanation: "setup.admin_made.explanation",
  again: "never",
  offer: "setup_made"
};
var administratorBack = {
  title: "setup.admin_made",
  explanation: "recovery.made.explanation",
  again: "never",
  offer: "setup_made"
};
function isAtName() {
  return location.port === "";
}
function firstSignInView(outcome) {
  const isAnothers = outcome.kind === "refused" && ["login.refused", "device.not_paired", "device.refused"].includes(outcome.error.code);
  return isAnothers ? { title: "setup.made.refused", explanation: "setup.made.refused.explanation", again: "never" } : signInView(outcome);
}
function setupView(outcome) {
  if (outcome.kind !== "answered") {
    const isElsewhere2 = outcome.kind === "refused" && outcome.error.code === "gateway.not_found";
    return isElsewhere2 ? notSetUp : unavailable(outcome);
  }
  const { answer } = outcome;
  switch (answer.kind) {
    case "code_needed":
      return codeNeeded;
    case "name_needed":
      return nameNeeded;
    case "name_chosen":
      return {
        title: "setup.name_chosen",
        explanation: "setup.name_chosen.explanation",
        again: "when_seen",
        offer: "setup_check",
        chosen: answer.value
      };
    case "named":
      if (!isAtName()) {
        return named(answer.value.name);
      }
      return answer.value.is_swap_accepted === true ? { ...adminNeeded, warning: "setup.swap_accepted" } : adminNeeded;
  }
}
function named(host) {
  return {
    title: "setup.named",
    explanation: "setup.named.explanation",
    again: "never",
    offer: "setup_moved",
    host
  };
}
function understood(typed) {
  const refused = { kind: "refused", why: "error.setup.name_refused" };
  const trimmed = typed.trim();
  const address = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  if (!URL.canParse(address)) {
    return refused;
  }
  const url = new URL(address);
  if (url.href !== `https://${url.hostname}/`) {
    return refused;
  }
  const host = url.hostname.replaceAll(/\.$/g, "");
  if (/^\[|^[\d.]+$/.test(host)) {
    return { kind: "refused", why: "error.setup.name_is_address" };
  }
  return host.includes(".") ? { kind: "name", host } : refused;
}
function markErrorKey(outcome) {
  return outcome.kind === "refused" ? errorTextKey(outcome.error) : "setup.not_reached";
}
function nameErrorKey(outcome) {
  return isInDoubt(outcome) ? "setup.name_in_doubt" : refusedKey(outcome);
}
function mayHaveOpened(outcome) {
  const isUsed = outcome.kind === "refused" && outcome.error.code === "setup.code_used";
  return isUsed || isInDoubt(outcome);
}
var secretErrorKey = (outcome) => refusedKey(outcome);
function enrollStepErrorKey(outcome) {
  const isRefused = (code) => outcome.kind === "refused" && outcome.error.code === code;
  if (isRefused("setup.code_expired")) {
    return "enroll.too_late";
  }
  const isElsewhere2 = isRefused("session.ended") || outcome.kind === "unsigned" && outcome.why === "no_session";
  return isElsewhere2 ? "enroll.elsewhere" : refusedKey(outcome);
}
var passphraseErrorKey = (outcome) => refusedKey(outcome);
var unlockErrorKey = (outcome) => refusedKey(outcome);
function enrollErrorKey(failure) {
  switch (failure.kind) {
    case "not_given":
      return "setup.admin.not_given";
    case "other_address":
      return "passkey.other_address";
    case "no_passkeys":
      return "passkey.none";
    case "unsigned":
      return unsignedTextKey(failure);
    default:
      return isInDoubt(failure) ? "enroll.in_doubt" : refusedKey(failure);
  }
}
function pairErrorKey(failure) {
  if (failure.kind === "refused") {
    switch (failure.error.code) {
      case "pairing.code_mistyped":
        return "pair.code.mistyped";
      case "pairing.code_refused":
        return "pair.code.refused";
      case "setup.too_many_tries":
        return "pair.too_many_tries";
    }
  }
  return failure.kind !== "unsigned" && isInDoubt(failure) ? "pair.in_doubt" : refusedKey(failure);
}
var SYMBOLS = "abcdefghijkmnpqrstuvwxyz23456789";
var GROUPS = 5;
var GROUP = 5;
function newTopic() {
  const groups = Array.from({ length: GROUPS }, () => {
    const random = crypto.getRandomValues(new Uint8Array(GROUP));
    return Array.from(random, (byte) => {
      const place = byte % SYMBOLS.length;
      return SYMBOLS.slice(place, place + 1);
    }).join("");
  });
  return groups.join("-");
}
var alertsErrorKey = (outcome) => refusedKey(outcome);
function administratorErrorKey(failure) {
  switch (failure.kind) {
    case "not_given":
      return "setup.admin.not_given";
    case "other_address":
      return "passkey.other_address";
    case "no_passkeys":
      return "passkey.none";
    case "unsigned":
      return failure.why === "no_storage" ? "setup.admin.no_storage" : unsignedTextKey(failure);
    default:
      return isInDoubt(failure) ? "setup.admin.in_doubt" : refusedKey(failure);
  }
}
function codeErrorKey(outcome) {
  return isInDoubt(outcome) ? "setup.code_in_doubt" : refusedKey(outcome);
}
function isInDoubt(outcome) {
  return outcome.kind === "no_answer" || outcome.kind === "refused" && outcome.error.retry_class === "unknown_outcome";
}
function refusedKey(outcome) {
  switch (outcome.kind) {
    case "unsigned":
      return unsignedTextKey(outcome);
    case "refused":
      return outcome.error.code === "setup.too_many_tries" && isAtName() ? "setup.too_many_tries.at_name" : errorTextKey(outcome.error);
    default:
      return "error.unknown_outcome";
  }
}

// src/devices.ts
function reasonOf(outcome) {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      return "error.retryable";
  }
}
var Devices = class extends Component {
  static properties = {
    devices: { state: true },
    asked: { state: true },
    said: { state: true },
    isWrong: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
      ul {
        margin: 1.25rem 0;
        padding: 0;
        list-style: none;
      }
      li {
        margin-bottom: 1.5rem;
      }
      li p {
        margin: 0.25rem 0 0;
      }
      h2 {
        margin: 0 0 0.75rem;
        font-size: 1.25rem;
      }
      h2:focus {
        outline: none;
      }
      .apart {
        font-weight: 600;
      }
      .wrong {
        margin: 0.75rem 0 0;
        color: var(--accent-text);
      }
    `
  ];
  stopListening;
  gone = new AbortController();
  /** Counts the readings. An answer from before the last one that is `shown` is not shown any more. */
  readings = 0;
  shown = 0;
  constructor() {
    super();
    this.devices = null;
    this.asked = null;
    this.said = null;
    this.isWrong = false;
    this.isTrying = false;
  }
  connectedCallback() {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(({ everything }) => {
      if (everything) {
        void this.readByItself();
      }
    });
    void this.readThem();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.stopListening?.();
    this.gone.abort();
  }
  readThem = async () => {
    this.readings += 1;
    const { readings } = this;
    const outcome = await read(routes.devices, isDeviceList);
    if (readings < this.shown) {
      return;
    }
    if (outcome.kind === "answered") {
      this.put(readings, outcome.answer);
    } else if (outcome.kind === "refused" && outcome.error.code === "session.unproven") {
      this.dispatchEvent(new Event("unproven"));
    } else if (outcome.kind === "refused" && outcome.error.code === "session.ended") {
      this.dispatchEvent(new Event("over"));
    } else {
      this.say(reasonOf(outcome));
    }
  };
  tryAgain = async () => {
    this.said = null;
    await this.readThem();
  };
  /** Where no answer comes, what is on the screen stays. */
  async readByItself() {
    this.readings += 1;
    const { readings } = this;
    const outcome = await readAgain(this.gone.signal, routes.devices, isDeviceList);
    if (outcome.kind === "answered" && readings > this.shown) {
      this.put(readings, outcome.answer);
    }
  }
  put(reading, { devices }) {
    this.shown = reading;
    if (this.devices === null) {
      this.said = null;
    }
    this.devices = devices;
  }
  say(said, isWrong = true) {
    this.said = said;
    this.isWrong = isWrong;
  }
  ask = async (one) => {
    this.said = null;
    this.asked = one;
    await this.updateComplete;
    this.renderRoot.querySelector("h2")?.focus();
  };
  goBack = async () => {
    this.asked = null;
    await this.updateComplete;
    this.renderRoot.querySelector("h1")?.focus();
  };
  async takeAway({ id }) {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    const outcome = await change(routes.removeDevice, { device: id }, isRemovedDevice);
    if (outcome.kind === "answered" && outcome.answer.was_this) {
      await forgetRemoved(id);
      this.dispatchEvent(new Event("removed"));
      return;
    }
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.say("devices.removed", false);
    } else if (isInDoubt(outcome)) {
      this.say("devices.in_doubt");
    } else if (outcome.kind === "refused" && outcome.error.code === "gateway.not_found") {
      this.say("devices.gone", false);
    } else {
      this.say(reasonOf(outcome));
    }
    await this.goBack();
    await this.readThem();
  }
  render() {
    return b2`
      <h1 tabindex="-1">${text("devices.title")}</h1>
      ${this.asked === null ? this.listed() : this.confirming(this.asked)}
    `;
  }
  listed() {
    return b2`
      <p>${text("devices.explanation")}</p>
      <div role="status">${this.said === null ? A : b2`<p class=${this.isWrong ? "wrong" : ""}>${text(this.said)}</p>`}</div>
      ${this.devices === null ? A : b2`<ul>
            ${this.devices.map(
      (one) => b2`<li>
                ${this.described(one)}
                <button type="button" class="other" @click=${() => this.ask(one)}>${text("devices.remove")}</button>
              </li>`
    )}
          </ul>`}
      ${this.devices === null && this.said !== null ? b2`<button type="button" @click=${this.tryAgain}>${text("action.again")}</button>` : A}
    `;
  }
  /** What there is to tell one from another. */
  described(one) {
    return b2`
      ${one.is_this ? b2`<p class="apart">${text("devices.this")}</p>` : A}
      <p>${text("devices.paired", { when: new Date(one.paired_at) })}</p>
      <p>${one.signed_in_at === void 0 ? text("devices.unused") : text("devices.signed_in_at", { when: new Date(one.signed_in_at) })}</p>
      ${one.is_signed_in && !one.is_this ? b2`<p>${text("devices.signed_in")}</p>` : A}
    `;
  }
  confirming(one) {
    const isLast = this.devices?.every(({ id }) => id === one.id);
    return b2`
      <h2 tabindex="-1">${text("devices.confirm")}</h2>
      ${this.described(one)}
      <p>${text(one.is_this ? "devices.confirm.this" : "devices.confirm.other")}</p>
      <p>${text(isLast ? "devices.confirm.last" : "devices.confirm.again")}</p>
      <p>${text("devices.confirm.stays")}</p>
      <button type="button" ?disabled=${this.isTrying} @click=${() => this.takeAway(one)}>${text("devices.confirm.remove")}</button>
      <button type="button" class="other" ?disabled=${this.isTrying} @click=${this.goBack}>${text("devices.confirm.keep")}</button>
    `;
  }
};
customElements.define("vilicus-devices", Devices);

// src/pages.ts
var pages = {
  "/": "home",
  "/admin-recovery": "admin_recovery",
  "/enroll": "enroll_from_host",
  "/pair": "pair",
  "/reenroll": "reenroll",
  "/check": "check",
  "/profile": "profile",
  "/members": "members",
  "/private-destinations": "private_destinations",
  "/audit-sink": "audit_sink",
  "/additions": "additions",
  "/alerts": "alerts",
  "/audit-log": "audit_log",
  "/devices": "devices"
};
function pageAt(path) {
  return isPath(path) ? pages[path] : "not_found";
}
function isPath(path) {
  return Object.hasOwn(pages, path);
}

// src/private-destinations.ts
function portOf(value) {
  if (typeof value !== "bigint") {
    throw new RangeError("no port");
  }
  return value.toString();
}
var PlaceOf = class extends Component {
  static properties = {
    place: { attribute: false }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
        margin-bottom: 0.75rem;
      }
      .part {
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
    `
  ];
  render() {
    const { place } = this;
    if (place === void 0) {
      return b2``;
    }
    return b2`
      <p class="part">${text("private.host")}</p>
      <vilicus-foreign-text .foreign=${place.host}></vilicus-foreign-text>
      <p>${text("private.port.is", { port: place.port })}</p>
      ${place.range === void 0 ? A : b2`<p class="part">${text("private.range")}</p>
            <vilicus-foreign-text .foreign=${place.range}></vilicus-foreign-text>`}
    `;
  }
};
customElements.define("vilicus-private-place", PlaceOf);
var ConfirmPlace = class extends Confirm {
  static properties = {
    ...Confirm.properties,
    named: { attribute: false }
  };
  constructor() {
    super();
    this.named = void 0;
  }
  rangeNow({ host, port }) {
    const now = this.named?.find((one) => one.host === host.foreign && one.port.toString() === port);
    return now === void 0 ? void 0 : { foreign: now.range };
  }
};
var ConfirmNaming = class extends ConfirmPlace {
  actionName = "instance.name_private_destination";
  understand(parameters) {
    const field = fieldsOf(parameters, ["host", "port", "range"]);
    return { host: textOf(field("host")), port: portOf(field("port")), range: textOf(field("range")) };
  }
  describe(what) {
    const now = this.rangeNow(what);
    return b2`<p>${text("private.confirm.name")}</p>
      <vilicus-private-place .place=${what}></vilicus-private-place>
      ${now === void 0 || now.foreign === what.range?.foreign ? A : b2`<p>${text("private.confirm.replaces")}</p>
            <vilicus-foreign-text .foreign=${now}></vilicus-foreign-text>`}
      <p>${text("private.confirm.told")}</p>`;
  }
};
customElements.define("vilicus-confirm-private-destination", ConfirmNaming);
var ConfirmRemoval = class extends ConfirmPlace {
  actionName = "instance.remove_private_destination";
  understand(parameters) {
    const field = fieldsOf(parameters, ["host", "port"]);
    return { host: textOf(field("host")), port: portOf(field("port")) };
  }
  describe(what) {
    const range = this.rangeNow(what);
    return b2`<p>${text("private.confirm.remove")}</p>
      <vilicus-private-place .place=${range === void 0 ? what : { ...what, range }}></vilicus-private-place>
      <p>${text("private.confirm.told")}</p>`;
  }
};
customElements.define("vilicus-confirm-private-destination-removal", ConfirmRemoval);
function reasonOf2(outcome) {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      return "error.retryable";
  }
}
var PrivateDestinations = class extends Component {
  static properties = {
    named: { state: true },
    asked: { state: true },
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
      ul {
        margin: 1.25rem 0;
        padding: 0;
        list-style: none;
      }
      li {
        margin-bottom: 1.25rem;
      }
      label {
        display: block;
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
      input {
        box-sizing: border-box;
        width: 100%;
        min-height: 2.75rem;
        margin-top: 0.375rem;
        padding: 0.5rem 0.75rem;
        border: 1px solid var(--quiet);
        border-radius: 0.375rem;
        background: var(--surface);
        color: var(--ink);
        font: 1.0625rem / 1.5 ui-monospace, monospace;
      }
      input:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
      }
      .wrong {
        margin: 0.75rem 0 0;
        color: var(--accent-text);
      }
    `
  ];
  constructor() {
    super();
    this.named = null;
    this.asked = null;
    this.error = null;
    this.isTrying = false;
  }
  connectedCallback() {
    super.connectedCallback();
    void this.readThem();
  }
  readThem = async () => {
    const outcome = await read(routes.privateDestinations, isNamedDestinations);
    if (outcome.kind === "answered") {
      this.named = outcome.answer.destinations;
      this.error = null;
    } else {
      this.error = reasonOf2(outcome);
    }
  };
  /** Shows what there is to confirm, once the Core says what that is. */
  async begin(asking2, isRemoval) {
    this.isTrying = true;
    const outcome = await asking2;
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.error = null;
      this.asked = { given: outcome.answer, isRemoval };
    } else {
      this.error = reasonOf2(outcome);
    }
  }
  beginNaming = async (submit) => {
    submit.preventDefault();
    if (this.isTrying) {
      return;
    }
    const typed = (id) => this.renderRoot.querySelector(`#${id}`)?.value.trim() ?? "";
    const port = typed("port");
    const destination = { host: typed("host"), port: /^\d{1,5}$/.test(port) ? Number(port) : 0, range: typed("range") };
    if (destination.port > 65535) {
      this.error = "error.private_destination.port";
      return;
    }
    await this.begin(change(routes.namePrivateDestination, destination, isStepUpPrompt), false);
  };
  beginRemoval = async ({ host, port }) => {
    if (!this.isTrying) {
      await this.begin(change(routes.removePrivateDestination, { host, port }, isStepUpPrompt), true);
    }
  };
  /** Goes back to the list, which says what there is now. */
  goBack = async () => {
    this.asked = null;
    await this.readThem();
  };
  render() {
    if (this.asked !== null) {
      const { given, isRemoval } = this.asked;
      const named2 = this.named ?? void 0;
      return b2`
        ${isRemoval ? b2`<vilicus-confirm-private-destination-removal .asked=${given} .named=${named2}></vilicus-confirm-private-destination-removal>` : b2`<vilicus-confirm-private-destination .asked=${given} .named=${named2}></vilicus-confirm-private-destination>`}
        <button type="button" @click=${this.goBack}>${text("private.back")}</button>
      `;
    }
    return b2`
      <h1 tabindex="-1">${text("private.title")}</h1>
      <p>${text("private.explanation")}</p>
      ${this.named === null ? A : this.listed(this.named)}
      <form @submit=${this.beginNaming}>
        ${this.field("host", "private.host", "private.host.hint")}
        ${this.field("port", "private.port", "private.port.hint")}
        ${this.field("range", "private.range", "private.range.hint")}
        <div role="status">${this.error === null ? A : b2`<p class="wrong">${text(this.error)}</p>`}</div>
        <button type="submit" ?disabled=${this.isTrying}>${text("private.name_it")}</button>
      </form>
    `;
  }
  field(id, label, hint) {
    return b2`
      <label for=${id}>${text(label)}</label>
      <input id=${id} type="text" autocomplete="off" autocapitalize="off" spellcheck="false" aria-describedby="${id}-hint" />
      <p id="${id}-hint" class="quiet">${text(hint)}</p>
    `;
  }
  listed(named2) {
    if (named2.length === 0) {
      return b2`<p>${text("private.none")}</p>`;
    }
    return b2`<ul>
      ${named2.map(
      (one) => b2`<li>
          <vilicus-private-place
            .place=${{ host: { foreign: one.host }, port: one.port.toString(), range: { foreign: one.range } }}
          ></vilicus-private-place>
          <p class="quiet">${text("private.since", { when: new Date(one.named_at) })}</p>
          <button type="button" ?disabled=${this.isTrying} @click=${() => this.beginRemoval(one)}>${text("private.remove")}</button>
        </li>`
    )}
    </ul>`;
  }
};
customElements.define("vilicus-private-destinations", PrivateDestinations);

// src/setup-style.ts
var steps = i`
  :host {
    display: block;
  }
  h2 {
    margin: 1.5rem 0 0.5rem;
    font-size: 1.1875rem;
    line-height: 1.3;
    overflow-wrap: anywhere;
  }
  button + p {
    margin-top: 1.25rem;
  }
  ol,
  ul {
    margin: 1.25rem 0;
    padding-inline-start: 1.5rem;
  }
  li {
    margin-bottom: 0.75rem;
    overflow-wrap: anywhere;
  }
  code {
    display: block;
    margin-top: 0.25rem;
    font-size: 1rem;
    overflow-wrap: anywhere;
  }
  label {
    display: block;
    font-weight: 600;
  }
  input[type=text] {
    box-sizing: border-box;
    width: 100%;
    min-height: 2.75rem;
    margin-top: 0.375rem;
    padding: 0.5rem 0.75rem;
    border: 1px solid var(--quiet);
    border-radius: 0.375rem;
    background: var(--surface);
    color: var(--ink);
    font: 1.0625rem / 1.5 ui-monospace, monospace;
  }
  fieldset {
    min-width: 0;
    margin: 1.25rem 0;
    padding: 0;
    border: 0;
  }
  legend {
    padding: 0;
    font-weight: 600;
  }
  .choice {
    display: flex;
    align-items: baseline;
    gap: 0.625rem;
    padding: 0.625rem 0;
    font-weight: 400;
    overflow-wrap: anywhere;
  }
  input[type=radio] {
    flex: none;
    width: 1.125rem;
    height: 1.125rem;
    margin: 0;
    accent-color: var(--accent);
  }
  summary {
    padding: 0.625rem 0;
    color: var(--accent-text);
    cursor: pointer;
  }
  a {
    color: var(--accent-text);
    overflow-wrap: anywhere;
  }
  input:focus-visible,
  summary:focus-visible,
  a:focus-visible {
    outline: 0.1875rem solid var(--focus);
    outline-offset: 0.1875rem;
  }
  .number {
    font: 600 2rem / 1.3 ui-monospace, monospace;
    overflow-wrap: normal;
  }
  .said p {
    margin: 0.5rem 0 0;
  }
  .wrong {
    color: var(--accent-text);
  }
`;

// src/recovery.ts
var counted = (typed) => typed.replaceAll(/[\s-]/g, "");
var DIGITS = new Map([..."0123456789ABCDEFGHJKMNPQRSTVWXYZ"].map((digit, value) => [digit, BigInt(value)]));
var READ_AS = { I: "1", L: "1", O: "0" };
var CHECK = 4093n;
var CHECK_BITS = 12n;
function isToken(typed) {
  const digits = counted(typed).toUpperCase();
  if (digits.length !== oneTimeTokenLength) {
    return false;
  }
  let number = 0n;
  for (const digit of digits) {
    const value = DIGITS.get(READ_AS[digit] ?? digit);
    if (value === void 0) {
      return false;
    }
    number = number * BigInt(DIGITS.size) + value;
  }
  return (number >> CHECK_BITS) % CHECK === number % (1n << CHECK_BITS);
}
var isTooLong = (typed) => counted(typed).length > oneTimeTokenLength;
var isRecoveryCode = (typed) => /^A/i.test(counted(typed)) && counted(typed).length > oneTimeTokenLength;
function recoveryErrorKey(failure) {
  if (failure.kind === "refused") {
    switch (failure.error.code) {
      case "setup.code_mistyped":
        return "recovery.token.mistyped";
      case "setup.code_refused":
        return "recovery.token.refused";
      case "setup.code_expired":
        return "recovery.token.expired";
      case "setup.code_used":
        return "recovery.token.used";
      case "setup.session_ended":
        return "recovery.ended";
      case "setup.too_many_tries":
        return "recovery.too_many_tries";
    }
  }
  const mayBeDone = (failure.kind === "no_answer" || failure.kind === "refused") && isInDoubt(failure);
  return mayBeDone ? "recovery.in_doubt" : administratorErrorKey(failure);
}
function keptShut(first, second) {
  return second.kind === "refused" && second.error.code === "setup.session_ended" ? first : second;
}
function hostErrorKey(failure) {
  if (failure.kind === "refused") {
    switch (failure.error.code) {
      case "setup.code_mistyped":
        return "enroll_host.token.mistyped";
      case "setup.code_refused":
        return "enroll_host.token.refused";
      case "setup.code_expired":
        return "enroll_host.token.expired";
      case "setup.code_used":
        return "enroll_host.token.used";
      case "setup.session_ended":
        return "enroll_host.ended";
      case "setup.too_many_tries":
        return "recovery.too_many_tries";
      case "gateway.not_found":
        return "enroll_host.not_due";
    }
  }
  const mayBeDone = (failure.kind === "no_answer" || failure.kind === "refused") && isInDoubt(failure);
  return mayBeDone ? "recovery.in_doubt" : enrollErrorKey(failure);
}
function reenrollErrorKey(failure) {
  if (failure.kind === "refused") {
    switch (failure.error.code) {
      case "setup.code_mistyped":
        return "reenroll.token.mistyped";
      case "setup.code_refused":
        return "reenroll.token.refused";
      case "setup.code_expired":
        return "reenroll.token.expired";
      case "setup.code_used":
        return "reenroll.token.used";
      case "setup.session_ended":
        return "reenroll.ended";
      case "setup.too_many_tries":
        return "recovery.too_many_tries";
      case "unlock.passphrase":
        return "reenroll.passphrase.wrong";
      case "unlock.tries_used":
        return "reenroll.passphrase.tries_used";
    }
  }
  const mayBeDone = (failure.kind === "no_answer" || failure.kind === "refused") && isInDoubt(failure);
  return mayBeDone ? "recovery.in_doubt" : enrollErrorKey(failure);
}
var unsettledKey = ({ why }) => why === "over" ? "recovery.passkey.not_known" : "recovery.passkey.in_doubt";

// src/setup-destination.ts
var HOST = "ntfy.sh";
var PORT = 443;
var TOPICS = { administrator: "vilicus-topic", member: "vilicus-topic-member" };
var SENT = { administrator: "vilicus-test-sent", member: "vilicus-test-sent-member" };
var ELSEWHERE = "";
var THERE = "there";
function keptTopic(owner) {
  const kept2 = sessionStorage.getItem(TOPICS[owner]);
  if (kept2 !== null) {
    return kept2;
  }
  const topic = newTopic();
  sessionStorage.setItem(TOPICS[owner], topic);
  return topic;
}
function forgetTest(owner) {
  sessionStorage.removeItem(TOPICS[owner]);
  sessionStorage.removeItem(SENT[owner]);
}
var ConfirmDestination = class extends Confirm {
  actionName = "administrator.change_destination";
  understand(parameters) {
    const hasToken = parameters instanceof Map && parameters.has("token");
    const field = fieldsOf(parameters, ["host", "port", "topic", "language", ...hasToken ? ["token"] : []]);
    const port = field("port");
    if (typeof port !== "bigint") {
      throw new RangeError("no port");
    }
    textOf(field("language"));
    return { host: textOf(field("host")), port: port.toString(), topic: textOf(field("topic")), hasToken };
  }
  describe({ host, port, topic, hasToken }) {
    return b2`
      <p>${text("alerts.confirm")}</p>
      <p>${text("alerts.host")}</p>
      <vilicus-foreign-text .foreign=${host}></vilicus-foreign-text>
      <p>${text("private.port.is", { port })}</p>
      <p>${text("alerts.topic")}</p>
      <vilicus-foreign-text .foreign=${topic}></vilicus-foreign-text>
      ${hasToken ? b2`<p>${text("alerts.confirm.token")}</p>` : A}
    `;
  }
};
customElements.define("vilicus-confirm-destination", ConfirmDestination);
var ConfirmOwnDestination = class extends ConfirmDestination {
  actionName = "member.change_destination";
};
customElements.define("vilicus-confirm-own-destination", ConfirmOwnDestination);
var SetupDestination = class extends Component {
  static properties = {
    isEnrolling: {},
    ofMember: { attribute: false },
    isComingBack: { attribute: false },
    isOnAccount: { attribute: false },
    offered: {},
    isAgain: { attribute: false },
    isElsewhere: { state: true },
    isSent: { state: true },
    asked: { state: true },
    isNaming: { state: true },
    server: { state: true },
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [controls, steps];
  topic = "";
  constructor() {
    super();
    this.isEnrolling = false;
    this.ofMember = false;
    this.isComingBack = false;
    this.isOnAccount = false;
    this.isAgain = false;
    this.isElsewhere = false;
    this.isSent = false;
    this.asked = null;
    this.isNaming = false;
    this.server = null;
    this.error = null;
    this.isTrying = false;
  }
  connectedCallback() {
    super.connectedCallback();
    this.topic = keptTopic(this.owner());
    const sent = sessionStorage.getItem(SENT[this.owner()]);
    this.isSent = sent !== null;
    this.isElsewhere = sent === ELSEWHERE;
  }
  owner() {
    return this.isEnrolling || this.ofMember || this.isComingBack ? "member" : "administrator";
  }
  typed(id) {
    return this.renderRoot.querySelector(`#${id}`)?.value.trim() ?? "";
  }
  /** What is typed, or that of the app. A port that is none is refused as one that there is not. */
  place() {
    const common = { topic: this.topic, language: language() };
    if (this.server === "app") {
      return { host: HOST, port: PORT, ...common };
    }
    if (this.server === "offered" && this.offered !== void 0) {
      return { host: this.offered.host, port: this.offered.port, ...common, ...this.token() };
    }
    const host = understood(this.typed("host"));
    const port = Number(this.typed("port") || PORT);
    return {
      // What is no name goes as it is typed, and the Core says so.
      host: host.kind === "name" ? host.host : this.typed("host"),
      port: Number.isInteger(port) && port > 0 && port <= 65535 ? port : 0,
      ...common,
      ...this.token()
    };
  }
  token() {
    const token = this.typed("token");
    return token === "" ? {} : { token };
  }
  sendTest = async (submit) => {
    submit.preventDefault();
    if (this.isComingBack) {
      await this.test(() => this.testBefore({ kind: "another", value: this.place() }));
      return;
    }
    const route = this.isEnrolling ? routes.testMemberDestination : routes.testDestination;
    await this.test(() => change(route, this.place(), isDestinationNext));
  };
  sendThere = async () => {
    await this.test(
      () => this.isComingBack ? this.testBefore({ kind: "stored" }) : read(routes.testDestinationAgain, isDestinationNext)
    );
  };
  /** The test of a member who comes back. */
  async testBefore(asked) {
    const outcome = await change(routes.testReenrollmentDestination, asked, isReenrollment);
    return outcome.kind === "answered" ? { kind: "answered", answer: { kind: "typed" } } : outcome;
  }
  async test(send) {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const outcome = await send();
    this.isTrying = false;
    if (outcome.kind === "answered") {
      if (outcome.answer.kind === "confirmed") {
        this.asked = outcome.answer.value;
        await this.updateComplete;
        const step = this.renderRoot.querySelector("vilicus-confirm-own-destination, vilicus-confirm-destination");
        await step?.focusTitle();
      } else {
        await this.testWent();
      }
      return;
    }
    if (isInDoubt(outcome)) {
      this.error = "alerts.sent_in_doubt";
      await this.testWent();
      return;
    }
    this.fail(outcome);
  }
  fail(outcome) {
    this.error = this.errorKey(outcome);
    if (this.isComingBack && outcome.kind === "refused" && outcome.error.code === "setup.session_ended") {
      this.dispatchEvent(new Event("over"));
    }
  }
  errorKey(outcome) {
    if (this.isComingBack) {
      return reenrollErrorKey(outcome);
    }
    return this.isEnrolling ? enrollStepErrorKey(outcome) : alertsErrorKey(outcome);
  }
  testWent = async () => {
    sessionStorage.setItem(SENT[this.owner()], this.asksWhere() ? THERE : ELSEWHERE);
    this.asked = null;
    this.isSent = true;
    await this.showFrom("input");
  };
  startAgain = async () => {
    sessionStorage.removeItem(SENT[this.owner()]);
    this.asked = null;
    this.isNaming = false;
    this.isSent = false;
    this.error = null;
    this.isElsewhere = false;
    await this.showFrom("h2");
  };
  chooseAnother = async () => {
    this.error = null;
    this.isElsewhere = true;
    await this.showFrom("h2");
  };
  nameServers = () => {
    this.isNaming = true;
  };
  takeOffered = () => {
    this.server = "offered";
  };
  takeHome = () => {
    this.server = "home";
  };
  takeOwn = () => {
    this.server = "own";
  };
  takeApp = () => {
    this.server = "app";
  };
  async showFrom(selector) {
    await this.updateComplete;
    this.renderRoot.querySelector(selector)?.focus();
  }
  giveReference = async (submit) => {
    submit.preventDefault();
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const typed = { reference: this.typed("reference") };
    const route = this.isEnrolling ? routes.finishEnrollment : routes.confirmDestination;
    const outcome = this.isComingBack ? await change(routes.confirmReenrollmentDestination, typed, isReenrollment) : await change(route, typed, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      forgetTest(this.owner());
      this.dispatchEvent(new Event("kept"));
      return;
    }
    if (outcome.kind === "refused" && outcome.error.code === "push.over") {
      await this.startAgain();
    }
    const inDoubt = this.isOnAccount ? "alerts.changed_in_doubt" : "alerts.kept_in_doubt";
    if (isInDoubt(outcome)) {
      this.error = inDoubt;
    } else {
      this.fail(outcome);
    }
    await this.showFrom("input");
  };
  render() {
    if (this.isNaming) {
      return b2`
        <vilicus-private-destinations></vilicus-private-destinations>
        <button type="button" class="other" @click=${this.startAgain}>${text("alerts.back")}</button>
      `;
    }
    if (this.asked !== null) {
      return b2`
        ${this.ofMember ? b2`<vilicus-confirm-own-destination .asked=${this.asked} @confirmed=${this.testWent}></vilicus-confirm-own-destination>` : b2`<vilicus-confirm-destination .asked=${this.asked} @confirmed=${this.testWent}></vilicus-confirm-destination>`}
        <button type="button" class="other" @click=${this.startAgain}>${text("alerts.back")}</button>
      `;
    }
    return b2`
      ${this.isSent ? this.received() : this.asksWhere() ? this.there() : this.given()}
      <div class="said" role="status">${this.said()}</div>
      ${this.isSent ? this.nothingCame() : A}
    `;
  }
  asksWhere() {
    return this.isAgain && !this.isElsewhere;
  }
  /** The place there is, for who came back. */
  there() {
    return b2`
      <h2 tabindex="-1">${text("alerts.there")}</h2>
      <p>${text("alerts.there.explanation")}</p>
      <button type="button" ?disabled=${this.isTrying} @click=${this.sendThere}>${text("alerts.there.send")}</button>
      <button type="button" class="other" ?disabled=${this.isTrying} @click=${this.chooseAnother}>
        ${text("alerts.there.other")}
      </button>
    `;
  }
  given() {
    return b2`
      <form @submit=${this.sendTest}>
        <h2 tabindex="-1">${text("alerts.server")}</h2>
        <fieldset>
          <legend>${text("alerts.server.explanation")}</legend>
          ${this.offered === void 0 || this.offered.host === HOST ? A : this.asAdministrator(this.offered)}
          <label class="choice" for="home">
            <input id="home" type="radio" name="server" ?checked=${this.server === "home"} @change=${this.takeHome} />
            <span>${text("alerts.server.home")}</span>
          </label>
          <label class="choice" for="own">
            <input id="own" type="radio" name="server" ?checked=${this.server === "own"} @change=${this.takeOwn} />
            <span>${text("alerts.server.own")}</span>
          </label>
          <p class="quiet">${text("alerts.server.own.explanation")}</p>
          <label class="choice" for="app">
            <input id="app" type="radio" name="server" ?checked=${this.server === "app"} @change=${this.takeApp} />
            <span>${text("alerts.server.app")}</span>
          </label>
          <p class="quiet">${text("alerts.server.app.explanation")}</p>
        </fieldset>
        ${this.server === "home" ? this.owner() === "member" ? this.namedByAdministrator() : this.home() : A}
        ${this.server === null ? A : this.onPhone(this.server !== "app")}
      </form>
      ${this.isAgain ? b2`<button type="button" class="other" @click=${this.startAgain}>${text("alerts.back")}</button>` : A}
    `;
  }
  onPhone(isOwn) {
    return b2`
      ${isOwn ? this.own(this.server === "offered") : A}
      <h2>${text("alerts.app")}</h2>
      <ol>
        <li>${text("alerts.app.install")}</li>
        <li>
          ${text(isOwn ? "alerts.app.subscribe.own" : "alerts.app.subscribe")}
          <code translate="no">${text("alerts.topic.words", { topic: this.topic })}</code>
        </li>
        <li>${text("alerts.app.allow")}</li>
      </ol>
      <p>${text("alerts.topic.secret")}</p>
      <button ?disabled=${this.isTrying}>${text("alerts.send")}</button>
    `;
  }
  /** The server that the administrator uses, which a new member need not type. */
  asAdministrator({ host }) {
    return b2`
      <label class="choice" for="offered">
        <input id="offered" type="radio" name="server" ?checked=${this.server === "offered"} @change=${this.takeOffered} />
        <span>${text("alerts.server.offered")}</span>
      </label>
      <p class="quiet">${text("alerts.server.offered.explanation", { host })}</p>
    `;
  }
  namedByAdministrator() {
    return b2`<p>${text("alerts.home.by_administrator")}</p>`;
  }
  address() {
    return b2`
      <p>
        <label for="host">${text("alerts.host")}</label>
        <input id="host" type="text" required autocomplete="off" autocapitalize="none" spellcheck="false" />
      </p>
      <p>
        <label for="port">${text("private.port")}</label>
        <input id="port" type="text" autocomplete="off" aria-describedby="port-hint" />
      </p>
      <p id="port-hint" class="quiet">${text("private.port.hint")}</p>
    `;
  }
  own(isKnown2) {
    return b2`
      ${isKnown2 ? A : this.address()}
      <p>
        <label for="token">${text("alerts.token")}</label>
        <input id="token" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" />
      </p>
    `;
  }
  /** What comes before all else for a server at home. */
  home() {
    return b2`
      <h2>${text("alerts.home")}</h2>
      <p>${text("alerts.home.explanation")}</p>
      <button type="button" class="other" @click=${this.nameServers}>${text("alerts.home.name")}</button>
    `;
  }
  received() {
    return b2`
      <form @submit=${this.giveReference}>
        <h2>${text("alerts.arrived")}</h2>
        <p>${text("alerts.arrived.explanation")}</p>
        <p>
          <label for="reference">${text("alerts.reference")}</label>
          <input id="reference" type="text" required autocomplete="off" autocapitalize="characters" spellcheck="false" />
        </p>
        <button ?disabled=${this.isTrying}>${text("alerts.check")}</button>
      </form>
    `;
  }
  nothingCame() {
    return b2`
      <h2>${text("alerts.nothing")}</h2>
      <p>${text(this.asksWhere() ? this.isComingBack ? "reenroll.there.nothing" : "alerts.there.nothing" : "alerts.nothing.explanation")}</p>
      <button type="button" class="other" @click=${this.startAgain}>${text("alerts.nothing.back")}</button>
    `;
  }
  said() {
    if (this.isTrying) {
      return b2`<p class="quiet">${text("alerts.trying")}</p>`;
    }
    return this.error === null ? b2`` : b2`<p class="wrong">${text(this.error)}</p>`;
  }
};
customElements.define("vilicus-setup-destination", SetupDestination);

// src/enroll.ts
var LANGUAGES = { fr: "enroll.language.french", en: "enroll.language.english" };
var ConfirmEnrolling = class extends Confirm {
  actionName = "administrator.enroll_member";
  understand(parameters) {
    const field = fieldsOf(parameters, ["name", "language"]);
    const spoken = textOf(field("language")).foreign;
    if (!isLanguage(spoken)) {
      throw new RangeError("no language");
    }
    return { called: textOf(field("name")), spoken };
  }
  describe({ called, spoken }) {
    return b2`
      <p>${text("enroll.confirm.name")}</p>
      <vilicus-foreign-text .foreign=${called}></vilicus-foreign-text>
      <p>${text("enroll.confirm.language", { language: text(LANGUAGES[spoken]) })}</p>
      <p><strong>${text("enroll.confirm.for_good")}</strong></p>
      <p>${text("enroll.confirm.which")}</p>
    `;
  }
};
customElements.define("vilicus-confirm-enrolling", ConfirmEnrolling);
var Enroll = class extends Component {
  static properties = {
    chosen: { state: true },
    stage: { state: true },
    error: { state: true },
    isMaking: { state: true }
  };
  static styles = [
    controls,
    steps,
    i`
      input[type=text] {
        font-family: inherit;
      }
      h2:focus {
        outline: none;
      }
    `
  ];
  constructor() {
    super();
    this.chosen = language();
    this.stage = { kind: "typing" };
    this.error = null;
    this.isMaking = false;
  }
  takeFrench = () => {
    this.chosen = "fr";
  };
  takeEnglish = () => {
    this.chosen = "en";
  };
  ask = async (submit) => {
    submit.preventDefault();
    await this.askFor({ name: this.renderRoot.querySelector("input")?.value ?? "", language: this.chosen });
  };
  async askFor(member) {
    if (this.isMaking) {
      return;
    }
    this.isMaking = true;
    this.error = null;
    const outcome = await change(routes.beginEnrollment, member, isStepUpPrompt);
    this.isMaking = false;
    if (outcome.kind === "answered") {
      this.stage = { kind: "confirming", member, asked: outcome.answer, isOver: false };
      return;
    }
    this.error = enrollErrorKey(outcome);
    if (this.stage.kind !== "typing") {
      await this.goBack();
    }
  }
  isOver = () => {
    if (this.stage.kind === "confirming") {
      this.stage = { ...this.stage, isOver: true };
    }
  };
  /** Another passkey can confirm it. */
  askAgain = async () => {
    if (this.stage.kind === "confirming") {
      await this.askFor(this.stage.member);
      await this.updateComplete;
      await this.renderRoot.querySelector("vilicus-confirm-enrolling")?.focusTitle();
    }
  };
  /** What was typed is there still. */
  goBack = async () => {
    this.stage = { kind: "typing" };
    await this.updateComplete;
    this.renderRoot.querySelector("input")?.focus();
  };
  isConfirmed = async () => {
    if (this.stage.kind === "confirming") {
      this.stage = { kind: "confirmed" };
      await this.updateComplete;
      this.renderRoot.querySelector("h2")?.focus();
    }
  };
  make = async () => {
    if (this.isMaking || this.stage.kind !== "confirmed") {
      return;
    }
    this.isMaking = true;
    this.error = null;
    const made = await beginMember();
    this.isMaking = false;
    if (made.kind === "answered") {
      forgetTest("member");
      this.dispatchEvent(new Event("made"));
      return;
    }
    this.error = enrollErrorKey(made);
    if (made.kind === "refused" && made.error.code === "registration.expired") {
      await this.goBack();
    }
  };
  render() {
    return b2`${this.typing(this.stage.kind !== "typing")}${this.next()}`;
  }
  /** What comes after the form. */
  next() {
    switch (this.stage.kind) {
      case "typing":
        return b2``;
      case "confirming":
        return b2`
          <vilicus-confirm-enrolling .asked=${this.stage.asked} @confirmed=${this.isConfirmed} @over=${this.isOver}></vilicus-confirm-enrolling>
          ${this.stage.isOver ? b2`<button type="button" ?disabled=${this.isMaking} @click=${this.askAgain}>${text("action.again")}</button>` : A}
          <button type="button" class="other" @click=${this.goBack}>${text("enroll.confirm.back")}</button>
        `;
      case "confirmed":
        return b2`
          <h2 tabindex="-1">${text("enroll.confirmed")}</h2>
          <p>${text("enroll.confirmed.explanation")}</p>
          <div class="said" role="status">${this.said("passkey.asking")}</div>
          <button type="button" ?disabled=${this.isMaking} @click=${this.make}>${text("enroll.make")}</button>
        `;
    }
  }
  typing(isHidden) {
    return b2`
      <form ?hidden=${isHidden} @submit=${this.ask}>
        <p>
          <label for="name">${text("enroll.name")}</label>
          <input id="name" type="text" required autocomplete="off" spellcheck="false" aria-describedby="name-hint" />
        </p>
        <p id="name-hint" class="quiet">${text("enroll.name.hint")}</p>
        <fieldset>
          <legend>${text("enroll.language")}</legend>
          <label class="choice" for="fr">
            <input id="fr" type="radio" name="language" ?checked=${this.chosen === "fr"} @change=${this.takeFrench} />
            <span>${text("enroll.language.french")}</span>
          </label>
          <label class="choice" for="en">
            <input id="en" type="radio" name="language" ?checked=${this.chosen === "en"} @change=${this.takeEnglish} />
            <span>${text("enroll.language.english")}</span>
          </label>
        </fieldset>
        <h2>${text("enroll.before")}</h2>
        <ul>
          <li>${text("enroll.before.time")}</li>
          <li>${text("enroll.before.ends", enrollmentMinutes)}</li>
          <li>${text("enroll.before.two")}</li>
          <li>${text("enroll.before.administration")}</li>
        </ul>
        <div class="said" role="status">${this.said("setup.secret.trying")}</div>
        <button ?disabled=${this.isMaking}>${text("enroll.ask")}</button>
      </form>
    `;
  }
  said(meanwhile) {
    if (this.isMaking) {
      return b2`<p class="quiet">${text(meanwhile)}</p>`;
    }
    return this.error === null ? b2`` : b2`<p class="wrong">${text(this.error)}</p>`;
  }
};
customElements.define("vilicus-enroll", Enroll);

// src/by-token.ts
var ByToken = class extends Component {
  static properties = {
    error: { state: true },
    isBusy: { state: true },
    isOpen: { state: true }
  };
  static styles = [controls, steps];
  constructor() {
    super();
    this.error = null;
    this.isBusy = false;
    this.isOpen = false;
  }
  /** What there is to know before the token is brought, besides how one gets it. */
  beforeToken() {
    return b2``;
  }
  giveToken = async (submit) => {
    submit.preventDefault();
    const field = this.renderRoot.querySelector("input");
    if (this.isBusy || field === null) {
      return;
    }
    const typed = field.value;
    if (isRecoveryCode(typed)) {
      field.value = "";
      this.error = "recovery.token.is_code";
    } else if (!isToken(typed)) {
      if (isTooLong(typed)) {
        field.value = "";
      }
      this.error = this.words.mistypedKey;
    } else {
      this.isBusy = true;
      this.error = await this.whatKeptShut(typed);
      this.isBusy = false;
      this.isOpen = this.error === null;
    }
    await this.updateComplete;
    if (this.isOpen) {
      this.renderRoot.querySelector("h2")?.focus();
    } else {
      field.focus();
    }
  };
  /** Whether the passkey is what comes next, once the token was brought. */
  isPasskeyNext() {
    return true;
  }
  /** What comes next when that is not the passkey. */
  otherStep() {
    return b2``;
  }
  render() {
    if (!this.isOpen) {
      return this.token();
    }
    return this.isPasskeyNext() ? this.passkey() : this.otherStep();
  }
  makeIt = async () => {
    await this.make();
    await this.updateComplete;
    if (!this.isOpen) {
      this.renderRoot.querySelector("input")?.focus();
    }
  };
  passkey() {
    return b2`
      ${this.beforehand()}
      <div class="said" role="status">${this.said(null, "passkey.asking")}</div>
      <button type="button" ?disabled=${this.isBusy} @click=${this.makeIt}>${text(this.words.makeKey)}</button>
    `;
  }
  token() {
    return b2`
      ${this.beforeToken()}
      <p><strong>${text("recovery.code_never_here")}</strong></p>
      <ol>
        <li>${text("setup.step.command")} <code>${text(this.words.commandKey)}</code></li>
        <li>${text(this.words.codeKey)}</li>
        <li>${text(this.words.stepKey)}</li>
      </ol>
      <form @submit=${this.giveToken}>
        <label for="token">${text(this.words.labelKey)}</label>
        <input
          id="token"
          type="text"
          autocomplete="off"
          autocapitalize="characters"
          spellcheck="false"
          aria-describedby="said"
          aria-invalid=${this.error === null ? "false" : "true"}
        />
        <div id="said" class="said" role="status">${this.said("recovery.token.hint", "recovery.token.trying")}</div>
        <button type="submit" ?disabled=${this.isBusy}>${text("recovery.token.give")}</button>
      </form>
    `;
  }
  /** What there is to say at a step: what it waits for, what went wrong, or else `hint`. */
  said(hint, waiting2) {
    if (this.isBusy) {
      return b2`<p class="quiet">${text(waiting2)}</p>`;
    }
    if (this.error !== null) {
      return b2`<p class="wrong">${text(this.error)}</p>`;
    }
    return hint === null ? b2`` : b2`<p class="quiet">${text(hint)}</p>`;
  }
};

// src/window.ts
var WINDOWS = [60, 240, 720, 1440];
function windowsBeside(proposed) {
  const all = WINDOWS.some((minutes) => minutes === proposed) ? [...WINDOWS] : [...WINDOWS, proposed];
  return all.sort((one, other) => one - other);
}
function leftUntil(until, now) {
  const minutes = Math.ceil((until - now) / 6e4);
  return minutes > 0 ? { hours: Math.trunc(minutes / 60), minutes: minutes % 60 } : null;
}
function nextChange(until, now) {
  return (until - now) % 6e4 || 6e4;
}

// src/time-left.ts
var READ_OUT = [5, 1];
var LATER_MS = 2e3;
var TimeLeft = class extends Component {
  static properties = {
    overAt: { attribute: false },
    overKey: { attribute: false },
    now: { state: true }
  };
  static styles = [
    controls,
    i`
      p {
        margin: 0 0 1rem;
        font-weight: 600;
      }
      /* Seen by nobody, and read out as it changes. */
      .read-out {
        position: absolute;
        width: 1px;
        height: 1px;
        overflow: hidden;
        clip-path: inset(50%);
      }
    `
  ];
  next;
  constructor() {
    super();
    this.overAt = Date.now();
    this.overKey = "enroll.time_over";
    this.now = this.overAt;
  }
  connectedCallback() {
    super.connectedCallback();
    this.tick();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    clearTimeout(this.next);
  }
  willUpdate(changed) {
    if (changed.has("overAt")) {
      this.tick();
    }
  }
  tick = () => {
    clearTimeout(this.next);
    this.now = Date.now();
    if (!this.isConnected) {
      return;
    }
    this.next = leftUntil(this.overAt, this.now) === null ? setTimeout(this.isOver, LATER_MS) : setTimeout(this.tick, nextChange(this.overAt, this.now));
  };
  isOver = () => {
    this.dispatchEvent(new Event("over"));
  };
  render() {
    const left = leftUntil(this.overAt, this.now);
    const minutes = left === null ? 0 : left.hours * 60 + left.minutes;
    return b2`
      <p>${this.said(minutes, left === null)}</p>
      <div class="read-out" role="status">
        ${left === null || READ_OUT.includes(minutes) ? this.said(minutes, left === null) : A}
      </div>
    `;
  }
  said(minutes, isOver2) {
    return b2`${isOver2 ? text(this.overKey) : text("enroll.time_left", { minutes })}`;
  }
};
customElements.define("vilicus-time-left", TimeLeft);

// src/enroll-from-host.ts
var EnrollFromHost = class extends ByToken {
  words = {
    commandKey: "enroll_host.command",
    codeKey: "enroll_host.step.code",
    stepKey: "enroll_host.step.token",
    labelKey: "enroll_host.token",
    mistypedKey: "enroll_host.token.mistyped",
    makeKey: "enroll_host.make"
  };
  /** Whom root named; not known when the answer to the token was lost. */
  named;
  /**
   * When the time for the whole enrollment is over, by the clock of this device. `null` for the first member, who has none
   * but that of their session.
   */
  overAt = null;
  /** Somebody made a passkey here before, and this browser does not know whether they are a member. */
  isUnsettled = false;
  isFor(called, secondsLeft) {
    this.named = called;
    this.overAt = secondsLeft === void 0 ? null : Date.now() + secondsLeft * 1e3;
  }
  async whatKeptShut(code) {
    const here = await memberHere();
    if (here.kind === "unsigned") {
      return unsignedTextKey(here);
    }
    if (here.kind === "enrolled") {
      return "enroll_host.taken";
    }
    this.isUnsettled = here.kind === "unsettled";
    const outcome = await change(routes.openHostEnrollment, { code }, isNamedMember);
    if (outcome.kind === "answered") {
      this.isFor(outcome.answer.member.name, outcome.answer.seconds_left);
      return null;
    }
    const begun = mayHaveOpened(outcome) ? await read(routes.beginHostEnrollment, isNewPasskey) : outcome;
    if (begun.kind !== "answered") {
      return hostErrorKey(keptShut(outcome, begun));
    }
    this.isFor(begun.answer.name, begun.answer.seconds_left);
    return null;
  }
  make = async () => {
    if (this.isBusy) {
      return;
    }
    this.isBusy = true;
    this.error = null;
    const made = await enrollFromHost(this.named);
    this.isBusy = false;
    if (made.kind === "answered") {
      forgetTest("member");
      this.dispatchEvent(new Event("made"));
      return;
    }
    if (made.kind === "other_name") {
      this.isFor(made.name, made.secondsLeft);
      this.error = "enroll_host.other_name";
      return;
    }
    this.error = hostErrorKey(made);
    this.isOpen = !(made.kind === "refused" && made.error.code === "setup.session_ended");
  };
  beforehand() {
    const { overAt } = this;
    return b2`
      <h2 tabindex="-1">${text("enroll_host.passkey", { name: this.named ?? "" })}</h2>
      ${overAt === null ? A : b2`<vilicus-time-left .overAt=${overAt} .overKey=${"enroll_host.time_over"}></vilicus-time-left>`}
      ${this.isUnsettled ? b2`<p>${text("enroll_host.passkey.unsettled")}</p>` : A}
      <ul>
        <li>${text("enroll_host.passkey.self")}</li>
        <li>${text("enroll.before.time")}</li>
        ${overAt === null ? b2`<li>${text("enroll.before.ends", enrollmentMinutes)}</li>` : A}
        <li>${text("enroll_host.passkey.browser")}</li>
      </ul>
    `;
  }
};
customElements.define("vilicus-enroll-from-host", EnrollFromHost);

// src/enroll-passphrase.ts
var EnrollPassphrase = class extends Component {
  static properties = {
    isSeen: { state: true },
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    steps,
    i`
      input[type=password] {
        box-sizing: border-box;
        width: 100%;
        min-height: 2.75rem;
        margin-top: 0.375rem;
        padding: 0.5rem 0.75rem;
        border: 1px solid var(--quiet);
        border-radius: 0.375rem;
        background: var(--surface);
        color: var(--ink);
        font: 1.0625rem / 1.5 ui-monospace, monospace;
      }
    `
  ];
  constructor() {
    super();
    this.isSeen = false;
    this.error = null;
    this.isTrying = false;
  }
  turn = () => {
    this.isSeen = !this.isSeen;
  };
  give = async (submit) => {
    submit.preventDefault();
    if (this.isTrying) {
      return;
    }
    const fields = Array.from(this.renderRoot.querySelectorAll("input"));
    const [passphrase = "", again = ""] = fields.map((field) => field.value);
    if (passphrase !== again) {
      this.error = "enroll.passphrase.differ";
      return;
    }
    this.isTrying = true;
    this.error = null;
    const outcome = await change(routes.setPassphrase, { passphrase }, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      for (const field of fields) {
        field.value = "";
      }
      this.dispatchEvent(new Event("kept"));
      return;
    }
    this.error = isInDoubt(outcome) ? "enroll.in_doubt" : enrollStepErrorKey(outcome);
    await this.updateComplete;
    fields[0]?.focus();
  };
  render() {
    const type = this.isSeen ? "text" : "password";
    return b2`
      <form @submit=${this.give}>
        <ul>
          <li>${text("enroll.passphrase.method")}</li>
          <li>${text("enroll.passphrase.own")}</li>
          <li>${text("enroll.passphrase.browser")}</li>
          <li>${text("enroll.passphrase.nobody")}</li>
        </ul>
        <p>
          <label for="passphrase">${text("enroll.passphrase.field")}</label>
          <input id="passphrase" type=${type} required autocomplete="new-password" autocapitalize="none" spellcheck="false" />
        </p>
        <p>
          <label for="again">${text("enroll.passphrase.again")}</label>
          <input id="again" type=${type} required autocomplete="new-password" autocapitalize="none" spellcheck="false" />
        </p>
        <div class="said" role="status">${this.said()}</div>
        <button ?disabled=${this.isTrying}>${text("enroll.passphrase.give")}</button>
        <button type="button" class="other" @click=${this.turn}>
          ${this.isSeen ? text("enroll.passphrase.hide") : text("enroll.passphrase.see")}
        </button>
      </form>
    `;
  }
  said() {
    if (this.isTrying) {
      return b2`<p class="quiet">${text("setup.secret.trying")}</p>`;
    }
    return this.error === null ? b2`` : b2`<p class="wrong">${text(this.error)}</p>`;
  }
};
customElements.define("vilicus-enroll-passphrase", EnrollPassphrase);

// src/additions.ts
var REFUSED = {
  done: "additions.refused.done",
  not_done: "additions.refused.not_done",
  in_doubt: "additions.refused.in_doubt"
};
var TAKEN_OVER = {
  done: "additions.taken_over.done",
  not_done: "additions.taken_over.not_done",
  in_doubt: "additions.taken_over.in_doubt"
};
var ConfirmRefusal = class extends Confirm {
  actionName = "member.refuse_addition";
  understand(parameters) {
    const field = fieldsOf(parameters, ["member", "name", "is_own"]);
    const isOwn = field("is_own");
    if (typeof isOwn !== "boolean") {
      throw new RangeError("no adult");
    }
    return { added: textOf(field("name")), isOwn };
  }
  describe({ added, isOwn }) {
    return b2`<p>${text(isOwn ? "additions.confirm.own" : "additions.confirm")}</p>
      <vilicus-foreign-text .foreign=${added}></vilicus-foreign-text>
      <p>${text("additions.confirm.lost")}</p>
      <p>${text("additions.confirm.keys")}</p>
      <p>${text("additions.confirm.told")}</p>`;
  }
  describeEnd({ added }, end) {
    return b2`<vilicus-foreign-text .foreign=${added}></vilicus-foreign-text>
      <p>${text(REFUSED[end])}</p>`;
  }
};
customElements.define("vilicus-confirm-refusal", ConfirmRefusal);
var ConfirmTakingOver = class extends Confirm {
  actionName = "member.take_over_addition";
  understand(parameters) {
    return textOf(fieldsOf(parameters, ["member", "name"])("name"));
  }
  describe(added) {
    return b2`<p>${text("additions.confirm.over")}</p>
      <vilicus-foreign-text .foreign=${added}></vilicus-foreign-text>
      <p>${text("additions.confirm.over.next")}</p>
      <p>${text("additions.confirm.told")}</p>`;
  }
  describeEnd(added, end) {
    return b2`<vilicus-foreign-text .foreign=${added}></vilicus-foreign-text>
      <p>${text(TAKEN_OVER[end])}</p>`;
  }
};
customElements.define("vilicus-confirm-taking-over", ConfirmTakingOver);
function reasonOf3(outcome) {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      return "error.retryable";
  }
}
var AGAIN_MS2 = 6e4;
var WaitingAdditions = class extends Component {
  static properties = {
    member: { attribute: false },
    told: { state: true }
  };
  stopListening;
  gone = new AbortController();
  next;
  constructor() {
    super();
    this.member = void 0;
    this.told = null;
  }
  willUpdate(changed) {
    if (changed.has("member") && this.hasUpdated) {
      this.gone.abort();
      this.gone = new AbortController();
      this.startOver();
      void this.readFirst();
    }
  }
  /** Has nothing on the screen of what was told. */
  startOver() {
    this.told = null;
  }
  connectedCallback() {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(({ everything }) => {
      if (everything) {
        void this.readAgain();
      }
    });
    void this.readFirst();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.stopListening?.();
    clearTimeout(this.next);
    this.gone.abort();
  }
  /** How far the addition is, to whoever may refuse it and, in words of their own, to the one who waits. */
  howFar({ state, may_refuse: mayRefuse }) {
    switch (state.kind) {
      case "delay":
        return b2`${text(mayRefuse ? "additions.delay" : "additions.delay.yours", { until: new Date(state.value.ends_at) })}`;
      case "unreached":
        return b2`${text("additions.unreached", { until: new Date(state.value.ends_at) })}`;
      case "adult_suspended":
        return b2`${text("additions.adult_suspended", { until: new Date(state.value.ends_at) })}`;
      case "suspended":
        return b2`${text("additions.suspended")}`;
      case "orphaned":
        return b2`${text(mayRefuse ? "additions.orphaned" : "additions.orphaned.yours")}`;
      case "unchecked":
        return b2`${text(mayRefuse ? "additions.unchecked" : "additions.unchecked.yours")}`;
      case "due":
        return b2`${text(mayRefuse ? "additions.due" : "additions.due.yours")}`;
    }
  }
  /** Who was added, and which adult answers for them, if one does. */
  whoOf(one) {
    if (one.state.kind === "orphaned") {
      return b2`<vilicus-foreign-text .foreign=${{ foreign: one.name }}></vilicus-foreign-text>`;
    }
    return b2`<vilicus-foreign-text .foreign=${{ foreign: one.name }}></vilicus-foreign-text>
      ${one.is_own ? b2`<p>${text("additions.by_you")}</p>` : A}
      ${one.is_own || one.added_by === void 0 ? A : b2`<p class="part">${text("additions.by")}</p>
            <vilicus-foreign-text .foreign=${{ foreign: one.added_by }}></vilicus-foreign-text>`}`;
  }
  hasTold(told) {
    this.told = told;
    this.plan();
  }
  /** Reads them by the page itself. Where no answer comes, what is on the screen stays. */
  async readAgain() {
    const { member } = this;
    const outcome = await readAgain(this.gone.signal, routes.pendingAdditions, isPendingAdditions);
    if (member !== this.member) {
      return;
    }
    if (outcome.kind === "answered") {
      this.hasTold(outcome.answer.additions);
    } else {
      this.plan();
    }
  }
  /** The Core tells nobody that a time is over: it is asked then, and until it says so too. */
  plan() {
    clearTimeout(this.next);
    const ends = (this.told ?? []).map(
      ({ state }) => "value" in state ? new Date(state.value.ends_at).getTime() : null
    );
    const [first] = ends.filter((end) => end !== null).sort((one, other) => one - other);
    if (this.isConnected && (first !== void 0 || this.told === null)) {
      const left = (first ?? 0) - Date.now();
      this.next = setTimeout(() => void this.readAgain(), left > AGAIN_MS2 ? left : AGAIN_MS2);
    }
  }
};
var Additions = class extends WaitingAdditions {
  static properties = {
    ...WaitingAdditions.properties,
    asked: { state: true },
    answer: { state: true },
    unread: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
      ul {
        margin: 1.25rem 0;
        padding: 0;
        list-style: none;
      }
      li {
        margin-bottom: 2rem;
      }
      .part {
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
      .wrong {
        color: var(--accent-text);
      }
    `
  ];
  constructor() {
    super();
    this.asked = null;
    this.answer = null;
    this.unread = null;
    this.isTrying = false;
  }
  startOver() {
    super.startOver();
    this.asked = null;
    this.answer = null;
    this.unread = null;
  }
  tryAgain = () => this.readFirst();
  async readFirst() {
    const { member } = this;
    const outcome = await read(routes.pendingAdditions, isPendingAdditions);
    if (member !== this.member) {
      return;
    }
    if (outcome.kind === "answered") {
      this.hasTold(outcome.answer.additions);
    } else {
      this.unread = reasonOf3(outcome);
      this.plan();
    }
  }
  hasTold(told) {
    super.hasTold(told);
    this.unread = null;
  }
  begin = async ({ member }, isRefusal) => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.answer = null;
    const outcome = await change(isRefusal ? routes.refuseAddition : routes.takeOverAddition, { member }, isStepUpPrompt);
    if (outcome.kind === "answered") {
      this.asked = { given: outcome.answer, isRefusal };
      await this.updateComplete;
      await this.renderRoot.querySelector("vilicus-confirm-refusal, vilicus-confirm-taking-over")?.focusTitle();
    } else {
      await this.readAgain();
      this.answer = reasonOf3(outcome);
    }
    this.isTrying = false;
  };
  /** Goes back to the list, which says what there is now. */
  goBack = async () => {
    this.asked = null;
    await this.updateComplete;
    this.renderRoot.querySelector("h1")?.focus();
    await this.readFirst();
  };
  render() {
    if (this.asked !== null) {
      const { given, isRefusal } = this.asked;
      return b2`
        ${isRefusal ? b2`<vilicus-confirm-refusal .asked=${given}></vilicus-confirm-refusal>` : b2`<vilicus-confirm-taking-over .asked=${given}></vilicus-confirm-taking-over>`}
        <button type="button" @click=${this.goBack}>${text("private.back")}</button>
      `;
    }
    const wrong = this.answer ?? this.unread;
    return b2`
      <h1 tabindex="-1">${text("additions.title")}</h1>
      <p>${text("additions.explanation")}</p>
      <div role="status">${wrong === null ? A : b2`<p class="wrong">${text(wrong)}</p>`}</div>
      ${this.told === null && this.unread !== null ? b2`<button type="button" @click=${this.tryAgain}>${text("action.again")}</button>` : A}
      ${this.told === null ? A : this.listed(this.told)}
    `;
  }
  listed(told) {
    if (told.length === 0) {
      return b2`<p>${text("additions.none")}</p>`;
    }
    return b2`<ul>
      ${told.map((one) => b2`<li>${this.shown(one)}</li>`)}
    </ul>`;
  }
  shown(one) {
    return b2`
      ${this.whoOf(one)}
      <p class="quiet">${text("additions.since", { when: new Date(one.enrolled_at) })}</p>
      <p>${this.howFar(one)}</p>
      ${one.is_checked || one.state.kind === "unchecked" ? A : b2`<p>${text("additions.not_checked")}</p>`}
      ${one.may_refuse && one.state.kind === "orphaned" ? b2`<button type="button" class="other" ?disabled=${this.isTrying} @click=${() => this.begin(one, false)}>
            ${text("additions.take_over")}
          </button>` : A}
      ${one.may_refuse ? b2`<button type="button" ?disabled=${this.isTrying} @click=${() => this.begin(one, true)}>
            ${text(one.is_own ? "additions.take_back" : "additions.refuse")}
          </button>` : A}
    `;
  }
};
customElements.define("vilicus-additions", Additions);
var AdditionsNotice = class extends WaitingAdditions {
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
      section {
        margin: 0 0 2rem;
        padding: 1rem;
        border: 0.125rem solid var(--accent);
        border-radius: 0.375rem;
        background: var(--surface);
      }
      h2 {
        margin: 0 0 0.75rem;
        font-size: 1.25rem;
        line-height: 1.3;
        overflow-wrap: anywhere;
      }
      a {
        color: var(--accent-text);
        overflow-wrap: anywhere;
      }
      a:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
      }
      .part {
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
    `
  ];
  readFirst() {
    return this.readAgain();
  }
  render() {
    return b2`<div role="status">${(this.told ?? []).map((one) => this.shown(one))}</div>`;
  }
  shown(one) {
    if (!one.may_refuse) {
      return b2`<section>
        <h2>${text("additions.yours")}</h2>
        <p>${this.howFar(one)}</p>
      </section>`;
    }
    return b2`<section>
      <h2>${text("additions.notice")}</h2>
      ${this.whoOf(one)}
      <p>${this.howFar(one)}</p>
      <p><a href="/additions">${text("additions.notice.look")}</a></p>
    </section>`;
  }
};
customElements.define("vilicus-additions-notice", AdditionsNotice);

// src/admin-recovery.ts
var AdminRecovery = class extends ByToken {
  words = {
    commandKey: "recovery.command",
    codeKey: "recovery.step.code",
    stepKey: "recovery.step.token",
    labelKey: "recovery.token",
    mistypedKey: "recovery.token.mistyped",
    makeKey: "setup.admin.make"
  };
  /** The passkey that was made and sent, of which it is not known whether it is stored. */
  unsettled = null;
  async whatKeptShut(code) {
    const outcome = await change(routes.openRecovery, { code }, isRecoveryStep);
    if (outcome.kind === "answered") {
      return null;
    }
    const begun = mayHaveOpened(outcome) ? await read(routes.beginRecovery, isNewPasskey) : outcome;
    return begun.kind === "answered" ? null : recoveryErrorKey(keptShut(outcome, begun));
  }
  make = async () => {
    if (this.isBusy) {
      return;
    }
    this.isBusy = true;
    this.error = null;
    const made = await comeBack(this.unsettled);
    this.isBusy = false;
    this.unsettled = null;
    if (made.kind === "unsettled") {
      this.error = unsettledKey(made);
      this.isOpen = made.why === "no_answer";
      this.unsettled = this.isOpen ? made.made : null;
      return;
    }
    if (made.kind === "answered") {
      this.dispatchEvent(new Event("made"));
      return;
    }
    this.error = recoveryErrorKey(made);
    this.isOpen = !(made.kind === "refused" && made.error.code === "setup.session_ended");
  };
  beforehand() {
    return b2`
      <h2 tabindex="-1">${text("recovery.passkey")}</h2>
      <ul>
        <li>${text("recovery.passkey.former")}</li>
        <li>${text("recovery.passkey.browser")}</li>
        <li>${text("setup.admin.device")}</li>
      </ul>
    `;
  }
};
customElements.define("vilicus-admin-recovery", AdminRecovery);

// src/audit-who.ts
var PRINCIPALS = {
  Member: "audit.by.Member",
  Cli: "audit.by.Cli",
  AiTask: "audit.by.AiTask",
  Plugin: "audit.by.Plugin",
  Event: "audit.by.Event",
  Rule: "audit.by.Rule",
  Display: "audit.by.Display",
  Adapter: "audit.by.Adapter",
  Playbook: "audit.by.Playbook"
};
var isKnown = (known, key) => Object.hasOwn(known, key);
function whoOf({ principal, whose }) {
  switch (whose.kind) {
    case "at_host":
      return "audit.by.at_host";
    case "itself":
      return "audit.by.itself";
    case "somebody_else":
      return "audit.by.somebody_else";
    case "own":
    case "administrator":
      if (principal === "Member") {
        return whose.kind === "own" ? "audit.by.you" : "audit.by.administrator";
      }
  }
  return isKnown(PRINCIPALS, principal) ? PRINCIPALS[principal] : "audit.by.Member";
}

// src/alert-words.ts
var happened = (kind) => `alert.${kind}`;
var toDo = (kind) => `alert.${kind}.do`;
function wordsOf(subject) {
  const kind = `${subject.kind}.${subject.value.kind}`;
  return isMessageKey(happened(kind)) ? { title: happened(kind), toDo: toDo(kind) } : { title: "alerts.unknown", toDo: "alerts.unknown.do" };
}
var LEADS = {
  "adults.private_destination_named": { path: "/private-destinations", title: "private.title" },
  "adults.private_destination_removed": { path: "/private-destinations", title: "private.title" },
  "adults.audit_sink_set": { path: "/audit-sink", title: "sink.title" },
  "adults.audit_sink_removed": { path: "/audit-sink", title: "sink.title" },
  "adults.audit_sink_unreached": { path: "/audit-sink", title: "sink.title" }
};
var leadOf = (subject) => LEADS[`${subject.kind}.${subject.value.kind}`];
var MEMBER = { shownAs: "member", titled: "alert.field.member" };
var AT_HOST = { shownAs: "at_host" };
var SERVER = { host: { shownAs: "foreign", titled: "alert.field.server" }, port: { shownAs: "port" } };
var AT = { shownAs: "instant", says: "alert.field.at" };
var ASKED_AT = { shownAs: "instant", says: "alert.field.asked_at" };
var ENDS_AT = { shownAs: "instant", says: "alert.field.ends_at" };
var CAUSE = { shownAs: "cause" };
var FROM_HOST = { shownAs: "flag", yes: "alert.field.from_host", no: "alert.field.not_from_host" };
var JOINED_WITH = {
  passkeys: { shownAs: "count", says: "alert.field.passkeys" },
  devices: { shownAs: "count", says: "alert.field.devices" }
};
var REACHED = {
  is_public: { shownAs: "flag", yes: "alert.field.public", no: "alert.field.not_public" },
  has_overlay: { shownAs: "flag", yes: "alert.field.overlay" }
};
var FILE = {
  module: { shownAs: "word", titled: "alert.field.module" },
  partition: { shownAs: "partition", titled: "alert.field.partition" }
};
var EVENT = {
  ...FILE,
  consumer: { shownAs: "word", titled: "alert.field.consumer" },
  dead_letter: { shownAs: "word", titled: "alert.field.dead_letter" }
};
var CHANGED = {
  change: { shownAs: "change" },
  passkeys_then: { shownAs: "count", says: "alert.field.passkeys_then" },
  devices_then: { shownAs: "count", says: "alert.field.paired_then" },
  at: AT
};
var SOCKET = { shownAs: "word", titled: "alert.field.socket" };
var FIELDS = {
  "adults.member_key_refused": { member: MEMBER },
  "adults.wrappers_refused": {},
  "adults.security_delays_suspended": { cause: CAUSE },
  "adults.suspension_acknowledged": {
    by: { shownAs: "doer" },
    is_own: { shownAs: "flag", yes: "alert.field.is_own" }
  },
  "adults.wrappers_missing": {},
  "adults.passkey_counter": { member: MEMBER },
  "adults.wrappers_unchecked": {},
  "adults.wrapper_write_missing": {},
  "adults.core_db_behind": {},
  "adults.certificate_expiring": { ends_at: ENDS_AT },
  "adults.audit_chain_broken": {},
  "adults.private_destination_named": {
    ...SERVER,
    range: { shownAs: "foreign", titled: "alert.field.range" },
    replaced: { shownAs: "foreign", titled: "alert.field.replaced" },
    at: AT
  },
  "adults.member_enrolled": { member: MEMBER, ...JOINED_WITH, from_host: FROM_HOST },
  "adults.private_destination_removed": { ...SERVER, has_sink: { shownAs: "flag", yes: "alert.field.has_sink" }, at: AT },
  "adults.audit_sink_set": { ...SERVER, at: AT },
  "adults.audit_sink_removed": { ...SERVER, at: AT },
  "adults.audit_sink_unreached": { ...SERVER, at: AT },
  "adults.administrator_recovered": { at: AT },
  "adults.admin_code_replacing": { at: ASKED_AT },
  "adults.administrator_unchecked": { at: AT },
  "adults.wrong_passphrases_at_host": { member: MEMBER },
  "adults.adult_added": { member: MEMBER, in_name_of: AT_HOST, ...JOINED_WITH },
  "adults.addition_ended": { member: { shownAs: "member", titled: "alert.field.not_added" }, in_name_of: AT_HOST },
  "adults.adult_admitted": { member: MEMBER, answered_by: { shownAs: "member", titled: "alert.field.answered_by" } },
  "adults.addition_taken_over": { member: { shownAs: "member", titled: "alert.field.added" }, by: { shownAs: "doer" } },
  "adults.adult_refused": {
    member: { shownAs: "member", titled: "alert.field.refused" },
    by: { shownAs: "doer" },
    in_name_of: AT_HOST,
    is_own: { shownAs: "flag", yes: "alert.field.answered" }
  },
  "adults.member_suspended": {
    member: MEMBER,
    in_name_of: AT_HOST,
    kept_passkeys: { shownAs: "count", says: "alert.field.kept_passkeys" },
    unpaired_devices: { shownAs: "count", says: "alert.field.unpaired_devices" },
    at: AT
  },
  "adults.exposure_changing": { ...REACHED, at: ASKED_AT },
  "adults.exposure_changed": { is_as_asked: { shownAs: "flag", no: "alert.field.not_as_asked" }, ...REACHED, at: AT },
  "adults.exposure_unknown": { at: AT },
  "adults.device_paired": {
    member: MEMBER,
    passkeys_then: { shownAs: "count", says: "alert.field.passkeys_then" },
    devices_then: { shownAs: "count", says: "alert.field.devices_then" },
    at: AT
  },
  "adults.member_reenrolled": {
    member: MEMBER,
    revoked_passkeys: { shownAs: "count", says: "alert.field.revoked_passkeys" },
    revoked_devices: { shownAs: "count", says: "alert.field.revoked_devices" },
    passkeys_then: { shownAs: "count", says: "alert.field.passkeys_then" },
    devices_then: { shownAs: "count", says: "alert.field.devices_then" },
    at: AT
  },
  "adults.kill_switch_triggered": { by: { shownAs: "doer" }, at: AT },
  "adults.kill_switch_lifted": { by: { shownAs: "doer" }, at: AT },
  "adults.account_changed": { whose: { shownAs: "actor", titled: "alert.field.account" }, ...CHANGED },
  "administrator.migration_failed": FILE,
  "administrator.newer_than_code": FILE,
  "administrator.dead_letter": EVENT,
  "administrator.module_faulted": FILE,
  "administrator.event_expired": EVENT,
  "administrator.no_space_to_migrate": {
    ...FILE,
    available: { shownAs: "megabytes", says: "alert.field.available" },
    required: { shownAs: "megabytes", says: "alert.field.required" }
  },
  "administrator.file_not_served": FILE,
  "administrator.malformed_outbox_row": FILE,
  "administrator.link_refused": FILE,
  "administrator.consumer_stuck": { ...FILE, consumer: { shownAs: "word", titled: "alert.field.stuck_consumer" } },
  "administrator.clocks_moved": { cause: CAUSE },
  "administrator.core_db_opened_late": {},
  "administrator.intruder_refused": { socket: SOCKET },
  "administrator.socket_stuck": { socket: SOCKET },
  "administrator.egress_proxy_away": {},
  "administrator.audit_writer_away": {},
  "administrator.audit_spool_full": {},
  "administrator.audit_spool_altered": {},
  "administrator.audit_entry_lost": {},
  "administrator.audit_entry_refused": {},
  "administrator.audit_log_replaced": {
    logs: { shownAs: "count", says: "alert.field.logs" },
    entries_before: { shownAs: "count", says: "alert.field.entries_before" }
  },
  "administrator.audit_end_lost": {
    entries_before: { shownAs: "count", says: "alert.field.entries_before" },
    entries_now: { shownAs: "count", says: "alert.field.entries_now" }
  },
  "administrator.audit_end_unchecked": {},
  "administrator.audit_chain_broken": {},
  "administrator.audit_chain_unchecked": {},
  "administrator.member_enrolled": { member: MEMBER, from_host: FROM_HOST },
  "administrator.household_unknown": {},
  "administrator.gateway_socket_missing": {},
  "administrator.certificate_expiring": { ends_at: ENDS_AT },
  "administrator.notifications_held": { recipient: { shownAs: "actor", titled: "alert.field.recipient" } },
  "administrator.administrator_unchecked": { at: AT },
  "administrator.account_changed": CHANGED,
  "administrator.alerts_dropped": {}
};
var MEGABYTE = 1e6;
var megabytes = (bytes) => Math.trunc(Number(bytes) / MEGABYTE);
var CAUSES = {
  clock_jump: "alert.cause.clock_jump",
  clock_behind: "alert.cause.clock_behind",
  delay_disagreement: "alert.cause.delay_disagreement"
};
var CHANGES = {
  passkey_added: "alert.change.passkey_added",
  passkey_removed: "alert.change.passkey_removed",
  device_removed: "alert.change.device_removed",
  passphrase: "alert.change.passphrase",
  passphrase_and_keys: "alert.change.passphrase_and_keys",
  destination: "alert.change.destination"
};
var AlertParts = class extends Component {
  static properties = {
    about: { attribute: false }
  };
  static styles = [
    controls,
    i`
      .part {
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
      code {
        overflow-wrap: anywhere;
      }
    `
  ];
  constructor() {
    super();
    this.about = void 0;
  }
  render() {
    const { about } = this;
    if (about === void 0 || wordsOf(about).title === "alerts.unknown" || !("value" in about.value)) {
      return b2``;
    }
    const ways = FIELDS[`${about.kind}.${about.value.kind}`];
    const carried = new Map(Object.entries(about.value.value));
    return b2`${Object.entries(ways).map(([field, way]) => this.shownField(way, carried.get(field)))}`;
  }
  /** A field that the alert carries, or nothing where it has none. What is carried is what the API says it is. */
  shownField(way, carried) {
    if (carried === void 0) {
      return b2``;
    }
    switch (way.shownAs) {
      case "member":
        return b2`${this.headed(way.titled)}${this.member(carried)}`;
      case "actor":
        return b2`${this.headed(way.titled)}${this.actor(carried)}`;
      case "doer":
        return this.doer(carried);
      case "at_host":
        return this.atHost(carried);
      case "partition":
        return b2`${this.headed(way.titled)}${this.partition(carried)}`;
      case "foreign":
        return b2`${this.headed(way.titled)}${this.foreign(carried)}`;
      case "word":
        return b2`${this.headed(way.titled)}${this.ofVilicus(carried)}`;
      case "flag": {
        const says = carried === true ? way.yes : way.no;
        return says === void 0 ? b2`` : b2`<p>${text(says)}</p>`;
      }
      case "cause":
        return b2`<p>${text(CAUSES[carried])}</p>`;
      case "change":
        return b2`<p>${text(CHANGES[carried.kind])}</p>`;
      case "port":
        return b2`<p>${text("private.port.is", { port: carried.toString() })}</p>`;
      case "count":
        return b2`<p>${text(way.says, { count: Number(carried) })}</p>`;
      case "megabytes":
        return b2`<p>${text(way.says, { size: megabytes(carried) })}</p>`;
      case "instant":
        return b2`<p>${text(way.says, { when: new Date(carried) })}</p>`;
    }
  }
  headed(key) {
    return b2`<p class="part">${text(key)}</p>`;
  }
  foreign(words) {
    return b2`<vilicus-foreign-text .foreign=${{ foreign: words }}></vilicus-foreign-text>`;
  }
  /** A word of Vilicus itself: what a part of it is called, or a number of the server. */
  ofVilicus(word) {
    return b2`<p><code>${text("text.foreign", { words: word })}</code></p>`;
  }
  member({ name: chosen, is_you: isYou }) {
    if (isYou) {
      return b2`<p>${text("audit.by.you")}</p>`;
    }
    return chosen === void 0 ? b2`<p>${text("alert.who.gone")}</p>` : b2`<p class="quiet">${text("alert.who.named")}</p>${this.foreign(chosen)}`;
  }
  /** Who did it, as an entry of the audit log says it. */
  by(kind) {
    const principal = kind === "nobody" ? "Cli" : "Member";
    return b2`<p>${text("audit.by", { who: text(whoOf({ principal, whose: { kind } })) })}</p>`;
  }
  doer(who) {
    if (who.kind !== "member") {
      return this.by(who.kind === "host" ? "nobody" : "administrator");
    }
    return who.value.is_you ? this.by("own") : b2`${this.headed("alert.field.by")}${this.member(who.value)}`;
  }
  atHost(who) {
    return who.is_you ? this.by("at_host") : b2`${this.headed("alert.field.in_name_of")}${this.member(who)}`;
  }
  actor(who) {
    return who.kind === "member" ? this.member(who.value) : b2`<p>${text("alert.who.administrator")}</p>`;
  }
  partition(whose) {
    switch (whose.kind) {
      case "member":
        return this.member(whose.value);
      case "household":
        return b2`<p>${text("alert.whose.household")}</p>`;
      case "home":
        return b2`<p>${text("alert.whose.home")}</p>`;
    }
  }
};
customElements.define("vilicus-alert-parts", AlertParts);

// src/alerts.ts
function reasonOf4(outcome) {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      return "error.retryable";
  }
}
var isSame = (one, other) => one.id === other.id && one.times === other.times;
var Alerts = class extends Component {
  static properties = {
    account: { attribute: false },
    isAdmin: { attribute: false },
    follow: { attribute: false },
    alertList: { state: true },
    drawn: { state: true },
    error: { state: true },
    isOld: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
      button {
        margin-bottom: 0.75rem;
      }
      ul {
        margin: 1.25rem 0;
        padding: 0;
        list-style: none;
      }
      li {
        margin-bottom: 1.25rem;
        padding: 1rem;
        border: 1px solid var(--line);
        border-radius: 0.375rem;
        background: var(--surface);
      }
      li.new {
        border-color: var(--accent);
        border-inline-start-width: 0.375rem;
      }
      h2 {
        margin: 0 0 0.5rem;
        font-size: 1.1875rem;
        line-height: 1.3;
        overflow-wrap: anywhere;
      }
      h2:focus {
        outline: none;
      }
      .state {
        margin: 0 0 0.25rem;
        font-weight: 600;
      }
      .wrong {
        color: var(--accent-text);
      }
      a {
        color: var(--accent-text);
        overflow-wrap: anywhere;
      }
      a:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
      }
    `
  ];
  stopListening;
  gone = new AbortController();
  /** Counts what was asked: an answer that comes after that to a later question is not shown. */
  asked = 0;
  constructor() {
    super();
    this.account = void 0;
    this.isAdmin = false;
    this.follow = void 0;
    this.alertList = null;
    this.drawn = [];
    this.error = null;
    this.isOld = false;
    this.isTrying = false;
  }
  willUpdate(changed) {
    if (changed.get("account") !== void 0) {
      this.alertList = null;
      this.drawn = [];
      this.error = null;
      this.isOld = false;
      void this.receive(readAgain(this.gone.signal, routes.alerts, isAlertList));
    }
  }
  connectedCallback() {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(({ everything }) => {
      if (everything) {
        void this.receive(readAgain(this.gone.signal, routes.alerts, isAlertList));
      }
    });
    void this.receive(read(routes.alerts, isAlertList));
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.stopListening?.();
    this.gone.abort();
  }
  async receive(asking2, marked = []) {
    this.asked += 1;
    const { asked } = this;
    const outcome = await asking2;
    if (asked !== this.asked || !this.isConnected) {
      return;
    }
    if (outcome.kind === "answered") {
      this.showList(outcome.answer, marked);
      this.error = null;
      this.isOld = false;
    } else {
      this.error = reasonOf4(outcome);
      this.isOld = true;
    }
  }
  /** Shows `list`, and lets what is new wait while something on the screen can be marked. `marked` was just now. */
  showList(list, marked) {
    const isHeld = this.drawn.some((one) => !one.is_seen);
    this.alertList = list;
    this.drawn = isHeld ? this.drawn.flatMap((old) => {
      const now = list.alerts.find((one) => one.id === old.id);
      if (now === void 0) {
        return [];
      }
      const isSeen = marked.some((one) => isSame(one, old));
      return [isSame(now, old) ? now : { ...old, is_seen: old.is_seen || isSeen }];
    }) : list.alerts;
  }
  /** How many new ones are not on the screen yet. */
  get late() {
    const isNew = (one) => !one.is_seen && !this.drawn.some((old) => isSame(one, old));
    return this.alertList?.alerts.filter(isNew).length ?? 0;
  }
  drawAll = async () => {
    this.drawn = this.alertList?.alerts ?? [];
    await this.updateComplete;
    this.renderRoot.querySelector("h1")?.focus();
  };
  again = () => {
    void this.receive(read(routes.alerts, isAlertList));
  };
  /** Says of `seen` how often each had been raised as it was read, so that one that came again stays new. */
  async mark(seen) {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    const alerts = seen.map(({ id, times }) => ({ id, times }));
    await this.receive(change(routes.markAlertsSeen, { alerts }, isAlertList), seen);
    this.isTrying = false;
    await this.updateComplete;
    const [first] = seen;
    this.renderRoot.querySelector(seen.length === 1 ? `#alert-${first?.id}` : "h1")?.focus();
  }
  render() {
    const { alertList: list, drawn, late } = this;
    const unseen = drawn.filter((one) => !one.is_seen);
    return b2`
      <h1 tabindex="-1">${text("alerts.list.title")}</h1>
      <p>${text("alerts.list.explanation")}</p>
      <div role="status">${this.standing()}</div>
      ${this.isOld ? b2`<button type="button" @click=${this.again}>${text("action.again")}</button>` : A}
      ${list?.is_waiting ? b2`<p>${text("alerts.waiting")}</p>` : A}
      ${late === 0 ? A : b2`<button type="button" @click=${this.drawAll}>${text("alerts.show_new", { all: late })}</button>`}
      ${list === null ? A : this.leftOut(list)}
      ${unseen.length === 0 ? A : b2`<p class="quiet">${text("alerts.list.seen_means")}</p>
            ${unseen.length === 1 ? A : b2`<button type="button" class="other" ?disabled=${this.isTrying} @click=${() => this.mark(unseen)}>
                  ${text("alerts.mark_all")}
                </button>`}`}
      ${drawn.length === 0 ? A : b2`<ul>
            ${drawn.map((one) => this.shown(one))}
          </ul>`}
      ${list === null ? A : this.waysIn(list)}
    `;
  }
  /** What comes into a region that is there already is read out. */
  standing() {
    if (this.error !== null) {
      return b2`<p class="wrong">${text(this.error)}</p>
        <p>${text(this.alertList === null ? "alerts.list.failed" : "alerts.list.old")}</p>`;
    }
    if (this.alertList === null) {
      return b2`<p class="quiet">${text("alerts.list.asking")}</p>`;
    }
    return this.alertList.alerts.length === 0 ? b2`<p>${text("alerts.list.none")}</p>` : b2``;
  }
  leftOut({ left_out: leftOut, left_out_seen: seen }) {
    const [all, security] = [Number(leftOut.all), Number(leftOut.security)];
    return b2`
      ${all === 0 ? A : b2`<p><strong>${text("alerts.left_out", { all })}</strong></p>`}
      ${security === 0 ? A : b2`<p><strong>${text("alerts.left_out.security", { security })}</strong></p>`}
      ${Number(seen) === 0 ? A : b2`<p class="quiet">${text("alerts.left_out.seen", { seen: Number(seen) })}</p>`}
    `;
  }
  shown(one) {
    const words = wordsOf(one.subject);
    const lead = this.isAdmin ? leadOf(one.subject) : void 0;
    const times = Number(one.times);
    return b2`<li class=${one.is_seen ? "" : "new"}>
      <p class="state">${text(one.is_seen ? "alerts.seen" : "alerts.new")}</p>
      ${one.is_security ? b2`<p class="state">${text("alerts.security")}</p>` : A}
      <h2 id="alert-${one.id}" tabindex="-1">${text(words.title)}</h2>
      <p class="quiet">${text("alerts.raised", { when: new Date(one.last_raised_at) })}</p>
      ${times === 1 ? A : b2`<p class="quiet">
            ${text("alerts.times", { times })} ${text("alerts.raised.first", { when: new Date(one.raised_at) })}
          </p>`}
      ${one.over_at === void 0 ? A : b2`<p>${text("alerts.over", { when: new Date(one.over_at) })}</p>`}
      <vilicus-alert-parts .about=${one.subject}></vilicus-alert-parts>
      <p>${text(words.toDo)}</p>
      ${lead === void 0 ? A : b2`<p><a href=${lead.path} @click=${this.follow}>${text(lead.title)}</a></p>`}
      ${one.is_seen ? A : b2`<button
            type="button"
            class="other"
            ?disabled=${this.isTrying}
            aria-describedby="alert-${one.id}"
            @click=${() => this.mark([one])}
          >
            ${text("alerts.mark")}
          </button>`}
    </li>`;
  }
  /** What there is now, beside the alerts of a way in that is new. */
  waysIn({ passkeys, devices }) {
    return b2`
      <h2>${text("alerts.own")}</h2>
      <p>${text("alerts.passkeys", { count: Number(passkeys) })}</p>
      <p>${text("alerts.devices", { count: Number(devices) })}</p>
      <p class="quiet">${text("alerts.own.explanation")}</p>
    `;
  }
};
customElements.define("vilicus-alerts", Alerts);
var AlertCount = class extends Component {
  static properties = {
    account: { attribute: false },
    follow: { attribute: false },
    unseen: { state: true },
    isUnread: { state: true }
  };
  static styles = i`
    a {
      display: inline-flex;
      align-items: center;
      min-height: 2.75rem;
      color: var(--ink);
      overflow-wrap: anywhere;
    }
    a.new {
      color: var(--accent-text);
      font-weight: 600;
    }
    a:focus-visible {
      outline: 0.1875rem solid var(--focus);
      outline-offset: 0.1875rem;
    }
  `;
  stopListening;
  gone = new AbortController();
  asked = 0;
  constructor() {
    super();
    this.account = void 0;
    this.follow = void 0;
    this.unseen = null;
    this.isUnread = false;
  }
  willUpdate(changed) {
    if (changed.get("account") !== void 0) {
      this.unseen = null;
      this.isUnread = false;
      void this.readIt();
    }
  }
  connectedCallback() {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(({ everything }) => {
      if (everything) {
        void this.readIt();
      }
    });
    void this.readIt();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.stopListening?.();
    this.gone.abort();
  }
  /** Where no answer comes, what is on the screen stays: the next notice has it read again. */
  async readIt() {
    this.asked += 1;
    const { asked } = this;
    const outcome = await readAgain(this.gone.signal, routes.unseenAlerts, isUnseenAlerts);
    if (asked !== this.asked || !this.isConnected) {
      return;
    }
    if (outcome.kind === "answered") {
      this.unseen = outcome.answer;
    }
    this.isUnread = this.unseen === null;
  }
  words(all) {
    if (this.isUnread) {
      return b2`${text("alerts.unread")}`;
    }
    if (all === 0) {
      return b2`${text("alerts.list.title")}`;
    }
    return Number(this.unseen?.security) === 0 ? b2`${text("alerts.unseen", { all })}` : b2`${text("alerts.unseen.security", { all })}`;
  }
  render() {
    const all = Number(this.unseen?.all ?? 0);
    return b2`<span role="status"
      ><a href="/alerts" class=${all > 0 ? "new" : ""} @click=${this.follow}>${this.words(all)}</a></span
    >`;
  }
};
customElements.define("vilicus-alert-count", AlertCount);

// src/audit-log.ts
var ACTIONS = {
  "member.unlock": "audit.did.member.unlock",
  "member.unlock_from_host": "audit.did.member.unlock_from_host",
  "member.extend_unlock": "audit.did.member.extend_unlock",
  "member.extend_unlock_from_host": "audit.did.member.extend_unlock_from_host",
  "member.unlock_at_host": "audit.did.member.unlock_at_host",
  "member.find": "audit.did.member.find",
  "member.list": "audit.did.member.list",
  "member.may_add_adult": "audit.did.member.may_add_adult",
  "member.add_adult": "audit.did.member.add_adult",
  "member.authorize_addition": "audit.did.member.authorize_addition",
  "member.cancel_addition": "audit.did.member.cancel_addition",
  "member.refuse_addition": "audit.did.member.refuse_addition",
  "member.take_over_addition": "audit.did.member.take_over_addition",
  "member.admitted": "audit.did.member.admitted",
  "member.may_refuse_adult": "audit.did.member.may_refuse_adult",
  "member.refuse_adult": "audit.did.member.refuse_adult",
  "member.authorize_refusal": "audit.did.member.authorize_refusal",
  "member.sign_added_out": "audit.did.member.sign_added_out",
  "member.added_signed_in": "audit.did.member.added_signed_in",
  "member.lock": "audit.did.member.lock",
  "member.suspend": "audit.did.member.suspend",
  "member.unlock_ended": "audit.did.member.unlock_ended",
  "member.recover": "audit.did.member.recover",
  "member.login": "audit.did.member.login",
  "member.logout": "audit.did.member.logout",
  "member.step_up": "audit.did.member.step_up",
  "member.add_passkey": "audit.did.member.add_passkey",
  "member.remove_passkey": "audit.did.member.remove_passkey",
  "member.change_passphrase": "audit.did.member.change_passphrase",
  "member.destination": "audit.did.member.destination",
  "member.change_destination": "audit.did.member.change_destination",
  "member.use_session": "audit.did.member.use_session",
  "member.prove_session": "audit.did.member.prove_session",
  "member.enroll": "audit.did.member.enroll",
  "member.enroll_from_host": "audit.did.member.enroll_from_host",
  "member.may_enroll_first": "audit.did.member.may_enroll_first",
  "member.enroll_first": "audit.did.member.enroll_first",
  "member.sign_first_out": "audit.did.member.sign_first_out",
  "member.first_signed_in": "audit.did.member.first_signed_in",
  "member.open_enrollment": "audit.did.member.open_enrollment",
  "member.add_device": "audit.did.member.add_device",
  "member.open_pairing": "audit.did.member.open_pairing",
  "member.add_device_from_host": "audit.did.member.add_device_from_host",
  "member.remove_device": "audit.did.member.remove_device",
  "member.authorize_reenrollment": "audit.did.member.authorize_reenrollment",
  "member.open_reenrollment": "audit.did.member.open_reenrollment",
  "member.reenroll": "audit.did.member.reenroll",
  "member.begin_reenrollment": "audit.did.member.begin_reenrollment",
  "member.reenrollment": "audit.did.member.reenrollment",
  "member.end_reenrollment": "audit.did.member.end_reenrollment",
  "device.pair": "audit.did.device.pair",
  "device.confirm_pairing": "audit.did.device.confirm_pairing",
  "device.end_pairing": "audit.did.device.end_pairing",
  "device.to_check": "audit.did.device.to_check",
  "device.sign_paired_out": "audit.did.device.sign_paired_out",
  "device.paired_signed_in": "audit.did.device.paired_signed_in",
  "device.remove_paired": "audit.did.device.remove_paired",
  "bootstrap.open": "audit.did.bootstrap.open",
  "bootstrap.name": "audit.did.bootstrap.name",
  "bootstrap.token": "audit.did.bootstrap.token",
  "bootstrap.restart": "audit.did.bootstrap.restart",
  "bootstrap.finish": "audit.did.bootstrap.finish",
  "administrator.create": "audit.did.administrator.create",
  "administrator.open_recovery": "audit.did.administrator.open_recovery",
  "administrator.recover": "audit.did.administrator.recover",
  "administrator.recovered": "audit.did.administrator.recovered",
  "administrator.check_passkey": "audit.did.administrator.check_passkey",
  "administrator.code": "audit.did.administrator.code",
  "administrator.code_kept": "audit.did.administrator.code_kept",
  "administrator.pass_over_check": "audit.did.administrator.pass_over_check",
  "administrator.check_refused": "audit.did.administrator.check_refused",
  "administrator.signed_in": "audit.did.administrator.signed_in",
  "administrator.pass_over_sign_in": "audit.did.administrator.pass_over_sign_in",
  "administrator.destination": "audit.did.administrator.destination",
  "administrator.change_destination": "audit.did.administrator.change_destination",
  "administrator.replace_code": "audit.did.administrator.replace_code",
  "administrator.enroll_member": "audit.did.administrator.enroll_member",
  "backup.secret": "audit.did.backup.secret",
  "instance.create": "audit.did.instance.create",
  "instance.name": "audit.did.instance.name",
  "instance.status": "audit.did.instance.status",
  "instance.set_audit_sink": "audit.did.instance.set_audit_sink",
  "instance.remove_audit_sink": "audit.did.instance.remove_audit_sink",
  "instance.name_private_destination": "audit.did.instance.name_private_destination",
  "instance.remove_private_destination": "audit.did.instance.remove_private_destination",
  "instance.listen": "audit.did.instance.listen",
  "host.acknowledge_swap": "audit.did.host.acknowledge_swap",
  "clock.acknowledge_jump": "audit.did.clock.acknowledge_jump",
  "clock.acknowledge": "audit.did.clock.acknowledge",
  "clock.state": "audit.did.clock.state",
  "kill_switch.trigger": "audit.did.kill_switch.trigger",
  "kill_switch.resume": "audit.did.kill_switch.resume",
  "audit.verify": "audit.did.audit.verify",
  "audit.loss": "audit.did.audit.loss",
  "audit.acknowledge": "audit.did.audit.acknowledge",
  "audit.open_sink_records": "audit.did.audit.open_sink_records",
  "audit.compare_sink": "audit.did.audit.compare_sink",
  "notification.send": "audit.did.notification.send",
  "socket.connect": "audit.did.socket.connect",
  "egress.connect": "audit.did.egress.connect",
  "tool.list": "audit.did.tool.list",
  "tool.call": "audit.did.tool.call",
  "tool.request": "audit.did.tool.request",
  "plugin.state": "audit.did.plugin.state",
  "events.replay": "audit.did.events.replay"
};
var TIERS = {
  "0": "audit.tier.0",
  "1": "audit.tier.1",
  "2": "audit.tier.2",
  H: "audit.tier.H"
};
function reasonOf5(outcome) {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      return "error.audit_log.unread";
  }
}
var AuditLog = class extends Component {
  static properties = {
    member: { attribute: false },
    entries: { state: true },
    last: { state: true },
    error: { state: true },
    isReading: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
      ol {
        margin: 1.25rem 0 0;
        padding: 0;
        list-style: none;
      }
      li {
        padding-block: 0.875rem;
        border-top: 1px solid var(--line);
      }
      li p {
        margin: 0;
      }
      .action {
        font-weight: 600;
      }
      vilicus-foreign-text {
        margin-top: 0.375rem;
      }
      h2 {
        margin: 2rem 0 0.5rem;
        font-size: 1.25rem;
      }
      summary {
        min-height: 1.5rem;
        cursor: pointer;
      }
      code {
        overflow-wrap: anywhere;
      }
      .wrong {
        margin: 0.75rem 0 0;
        color: var(--accent-text);
      }
    `
  ];
  constructor() {
    super();
    this.member = void 0;
    this.entries = [];
    this.last = null;
    this.error = null;
    this.isReading = false;
  }
  connectedCallback() {
    super.connectedCallback();
    void this.readLatest();
  }
  /** Nothing of one account stays for another, who may have signed in from another tab. */
  willUpdate(changed) {
    if (changed.has("member") && this.hasUpdated) {
      this.entries = [];
      this.last = null;
      this.error = null;
      void this.readLatest();
    }
  }
  /** Reads one page, after those there are or in their place. */
  async readPage(reading, isNext) {
    if (this.isReading) {
      return;
    }
    const { member } = this;
    this.isReading = true;
    const outcome = await reading();
    this.isReading = false;
    if (member !== this.member) {
      await this.readLatest();
      return;
    }
    if (outcome.kind === "answered") {
      const { entries } = outcome.answer;
      this.entries = isNext ? [...this.entries, ...entries] : entries;
      this.last = outcome.answer;
      this.error = null;
    } else {
      this.error = reasonOf5(outcome);
    }
  }
  readLatest = () => this.readPage(() => read(routes.auditLog, isAuditView), false);
  readEarlier = async () => {
    const before = this.last?.before;
    if (before !== void 0) {
      await this.readPage(() => read(routes.auditLogBefore, isAuditView, before), true);
    }
  };
  render() {
    const { last } = this;
    const hasMore = last?.before !== void 0;
    return b2`
      <h1 tabindex="-1">${text("audit.title")}</h1>
      <p>${text("audit.explanation")}</p>
      <ol>${this.entries.map((entry) => this.shownEntry(entry))}</ol>
      <div role="status">
        ${this.isReading ? b2`<p class="quiet">${text("audit.reading")}</p>` : A}
        ${this.error === null ? A : b2`<p class="wrong">${text(this.error)}</p>`}
        ${last === null || last.entries.length > 0 || this.isReading ? A : b2`${hasMore ? b2`<p>${text("audit.none_yet")}</p>` : this.entries.length === 0 ? b2`<p>${text("audit.none")}</p>` : A}`}
      </div>
      ${hasMore ? b2`<button type="button" ?disabled=${this.isReading} @click=${this.readEarlier}>${text("audit.earlier")}</button>` : A}
      <button type="button" class="other" ?disabled=${this.isReading} @click=${this.readLatest}>${text("audit.latest")}</button>
      ${last === null ? A : this.ofTheLog(last)}
    `;
  }
  shownEntry(entry) {
    const { at, outcome, parameters_hash: parametersHash, server, tier } = entry;
    const words = isKnown(ACTIONS, entry.name) ? ACTIONS[entry.name] : void 0;
    return b2`<li>
      ${words === void 0 ? b2`<p>${text("audit.action.unknown")}</p>${this.foreign({ foreign: entry.name })}` : b2`<p class="action">${text(words)}</p>`}
      <p>${text("audit.at", { when: new Date(at) })}</p>
      <p>${text("audit.by", { who: text(whoOf(entry)) })}</p>
      ${this.outcome(outcome)}
      ${isKnown(TIERS, tier) ? b2`<p class="quiet">${text(TIERS[tier])}</p>` : A}
      ${server === void 0 ? A : this.server(server)}
      ${parametersHash === void 0 ? A : b2`<details>
            <summary>${text("audit.parameters")}</summary>
            <p>${text("audit.parameters.explanation")}</p>
            <code>${text("text.foreign", { words: parametersHash })}</code>
          </details>`}
    </li>`;
  }
  outcome(outcome) {
    switch (outcome.kind) {
      case "done":
        return b2`<p>${text("audit.done")}</p>`;
      case "refused":
        return b2`<p>${text("audit.refused")} <code>${text("text.foreign", { words: outcome.value })}</code></p>`;
      case "failed":
        return b2`<p>${text("audit.failed")} <code>${text("text.foreign", { words: outcome.value })}</code></p>`;
      case "unknown":
        return b2`<p>${text("audit.unknown")}</p>`;
    }
  }
  /** The instance admin typed it. */
  server({ host, port, range }) {
    return b2`
      ${this.foreign({ foreign: host })}
      <p>${text("private.port.is", { port: port.toString() })}</p>
      ${range === void 0 ? A : b2`<p>${text("audit.range")}</p>${this.foreign({ foreign: range })}`}
    `;
  }
  foreign(foreign) {
    return b2`<vilicus-foreign-text .foreign=${foreign}></vilicus-foreign-text>`;
  }
  /** What is said of the log as a whole. */
  ofTheLog({ head_hash: headHash, sink }) {
    return b2`
      <h2>${text("audit.sink.title")}</h2>
      ${this.sink(sink)}
      <h2>${text("audit.head.title")}</h2>
      <p>${text("audit.head.explanation")}</p>
      <p><code>${text("text.foreign", { words: headHash })}</code></p>
      <p>${text("audit.head.information")}</p>
    `;
  }
  sink(sink) {
    switch (sink.kind) {
      case "absent":
        return b2`<p>${text("audit.sink.absent")}</p>`;
      case "not_yet":
        return b2`<p>${text("audit.sink.not_yet")}</p>`;
      case "takes":
        return b2`<p>${text("audit.sink.takes", { when: new Date(sink.value) })}</p>`;
      case "takes_nothing":
        return b2`<p class="wrong">${text("audit.sink.takes_nothing", { when: new Date(sink.value) })}</p>`;
    }
  }
};
customElements.define("vilicus-audit-log", AuditLog);

// src/audit-sink.ts
var ConfirmSetting = class extends Confirm {
  actionName = "instance.set_audit_sink";
  understand(parameters) {
    return textOf(fieldsOf(parameters, ["url"])("url"));
  }
  describe(url) {
    return b2`<p>${text("sink.confirm.set")}</p>
      <vilicus-foreign-text .foreign=${url}></vilicus-foreign-text>
      <p>${text("sink.confirm.replaces")}</p>
      <p>${text("private.confirm.told")}</p>`;
  }
};
customElements.define("vilicus-confirm-audit-sink", ConfirmSetting);
var ConfirmRemoval2 = class extends Confirm {
  actionName = "instance.remove_audit_sink";
  understand(parameters) {
    const field = fieldsOf(parameters, ["host", "port"]);
    const port = field("port");
    if (typeof port !== "bigint") {
      throw new RangeError("no port");
    }
    return { host: textOf(field("host")), port: port.toString() };
  }
  describe({ host, port }) {
    return b2`<p>${text("sink.confirm.remove")}</p>
      <vilicus-foreign-text .foreign=${host}></vilicus-foreign-text>
      <p>${text("private.port.is", { port })}</p>
      <p>${text("private.confirm.told")}</p>`;
  }
};
customElements.define("vilicus-confirm-audit-sink-removal", ConfirmRemoval2);
function reasonOf6(outcome) {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      return "error.retryable";
  }
}
var AuditSink = class extends Component {
  static properties = {
    sink: { state: true },
    asked: { state: true },
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
      .part {
        margin: 0.75rem 0 0;
        font-weight: 600;
      }
      label {
        display: block;
        margin: 1.25rem 0 0;
        font-weight: 600;
      }
      input {
        box-sizing: border-box;
        width: 100%;
        min-height: 2.75rem;
        margin-top: 0.375rem;
        padding: 0.5rem 0.75rem;
        border: 1px solid var(--quiet);
        border-radius: 0.375rem;
        background: var(--surface);
        color: var(--ink);
        font: 1.0625rem / 1.5 ui-monospace, monospace;
      }
      input:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
      }
      .wrong {
        margin: 0.75rem 0 0;
        color: var(--accent-text);
      }
    `
  ];
  constructor() {
    super();
    this.sink = null;
    this.asked = null;
    this.error = null;
    this.isTrying = false;
  }
  connectedCallback() {
    super.connectedCallback();
    void this.readIt();
  }
  readIt = async () => {
    const outcome = await read(routes.auditSink, isSinkStatus);
    if (outcome.kind === "answered") {
      this.sink = outcome.answer.sink;
      this.error = null;
    } else {
      this.error = reasonOf6(outcome);
    }
  };
  /** Shows what there is to confirm, once the Core says what that is. */
  async begin(asking2, isRemoval) {
    this.isTrying = true;
    const outcome = await asking2;
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.error = null;
      this.asked = { given: outcome.answer, isRemoval };
    } else {
      this.error = reasonOf6(outcome);
    }
  }
  beginSetting = async (submit) => {
    submit.preventDefault();
    if (!this.isTrying) {
      const url = this.renderRoot.querySelector("#url")?.value.trim() ?? "";
      await this.begin(change(routes.setAuditSink, { url }, isStepUpPrompt), false);
    }
  };
  beginRemoval = async ({ host, port }) => {
    if (!this.isTrying) {
      await this.begin(change(routes.removeAuditSink, { host, port }, isStepUpPrompt), true);
    }
  };
  /** Goes back to what there is now. */
  goBack = async () => {
    this.asked = null;
    await this.readIt();
  };
  render() {
    if (this.asked !== null) {
      const { given, isRemoval } = this.asked;
      return b2`
        ${isRemoval ? b2`<vilicus-confirm-audit-sink-removal .asked=${given}></vilicus-confirm-audit-sink-removal>` : b2`<vilicus-confirm-audit-sink .asked=${given}></vilicus-confirm-audit-sink>`}
        <button type="button" @click=${this.goBack}>${text("sink.back")}</button>
      `;
    }
    return b2`
      <h1 tabindex="-1">${text("sink.title")}</h1>
      <p>${text("sink.explanation")}</p>
      <p>${text("sink.learns")}</p>
      <p>${text("sink.key")}</p>
      ${this.sink === null ? A : this.shown(this.sink)}
      <form @submit=${this.beginSetting}>
        <label for="url">${text("sink.url")}</label>
        <input
          id="url"
          type="text"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          aria-describedby="url-hint"
        />
        <p id="url-hint" class="quiet">${text("sink.url.hint")}</p>
        <div role="status">${this.error === null ? A : b2`<p class="wrong">${text(this.error)}</p>`}</div>
        <button type="submit" ?disabled=${this.isTrying}>${text("sink.set")}</button>
      </form>
    `;
  }
  shown(sink) {
    if (sink === void 0) {
      return b2`<p>${text("sink.none")}</p>`;
    }
    const { taken_at: taken, failing_since: failing } = sink;
    return b2`
      <p class="part">${text("sink.now")}</p>
      <vilicus-foreign-text .foreign=${{ foreign: sink.host }}></vilicus-foreign-text>
      <p>${text("private.port.is", { port: sink.port.toString() })}</p>
      <p class="quiet">${text("sink.since", { when: new Date(sink.set_at) })}</p>
      <p>${taken === void 0 ? text("sink.taken.none") : text("sink.taken", { when: new Date(taken) })}</p>
      ${failing === void 0 ? A : b2`<p class="wrong">${text("sink.failing", { when: new Date(failing) })}</p>`}
      <button type="button" ?disabled=${this.isTrying} @click=${() => this.beginRemoval(sink)}>${text("sink.remove")}</button>
    `;
  }
};
customElements.define("vilicus-audit-sink", AuditSink);

// src/stopping.ts
var EVERYTHING2 = { kind: "everything" };
async function stopEverything() {
  const outcome = await changeAtOnce(routes.triggerKillSwitch, EVERYTHING2, isKillSwitchScope);
  switch (outcome.kind) {
    case "answered":
      return null;
    case "refused":
      return outcome.error.retry_class === "unknown_outcome" ? "stop.in_doubt" : errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      return "stop.in_doubt";
  }
}

// src/kill-switch.ts
var RESUMED = {
  done: "stopped.resumed",
  not_done: "stopped.still",
  in_doubt: "stopped.in_doubt"
};
var ConfirmResume = class extends Confirm {
  static properties = {
    ...Confirm.properties,
    lifts: { attribute: false }
  };
  actionName = "kill_switch.resume";
  constructor() {
    super();
    this.lifts = void 0;
  }
  understand(parameters) {
    const lifted = bytesOf(fieldsOf(parameters, ["switch"])("switch")).toHex();
    if (lifted !== this.lifts?.replaceAll("-", "")) {
      throw new RangeError("it is not the time that was shown");
    }
    return null;
  }
  describe() {
    return b2`<p>${text("stopped.confirm")}</p>
      <p>${text("stopped.confirm.anew")}</p>
      <p>${text("stopped.confirm.told")}</p>`;
  }
  describeEnd(_none, end) {
    return b2`<p>${text(RESUMED[end])}</p>`;
  }
};
customElements.define("vilicus-confirm-resume", ConfirmResume);
var KillSwitchNotice = class extends Component {
  static properties = {
    isAdmin: { attribute: false },
    whenTold: { attribute: false },
    inForce: { state: true },
    asked: { state: true },
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
      section {
        margin: 0 0 2rem;
        padding: 1rem;
        border: 0.125rem solid var(--accent);
        border-radius: 0.375rem;
        background: var(--surface);
      }
      h2 {
        margin: 0 0 0.75rem;
        font-size: 1.25rem;
        line-height: 1.3;
        overflow-wrap: anywhere;
      }
      .wrong {
        color: var(--accent-text);
      }
    `
  ];
  stopListening;
  gone = new AbortController();
  constructor() {
    super();
    this.isAdmin = false;
    this.whenTold = void 0;
    this.inForce = void 0;
    this.asked = null;
    this.error = null;
    this.isTrying = false;
  }
  connectedCallback() {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(({ everything }) => {
      if (everything) {
        void this.readIt();
      }
    });
    void this.readIt();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.stopListening?.();
    this.gone.abort();
  }
  /** A confirmation goes, finished or not, once everything was stopped again after the time that it is of. */
  willUpdate() {
    if (this.asked !== null && this.inForce !== void 0 && this.inForce.switch !== this.asked.lifts) {
      this.asked = null;
      this.error = null;
    }
  }
  /** Where no answer comes, what is on the screen stays: the next notice has it read again. */
  readIt = async () => {
    const outcome = await readAgain(this.gone.signal, routes.killSwitch, isKillSwitchStatus);
    if (outcome.kind === "answered") {
      this.inForce = outcome.answer.in_force;
      this.whenTold?.({ isStopped: this.inForce !== void 0 });
    }
  };
  /** Has a reader begin at the title, if there is one. */
  async focusTitle() {
    await this.updateComplete;
    this.renderRoot.querySelector("h2")?.focus();
  }
  begin = async (lifts) => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    const outcome = await change(routes.resume, { switch: lifts }, isStepUpPrompt);
    this.error = null;
    switch (outcome.kind) {
      case "answered":
        this.asked = { stepUp: outcome.answer, lifts };
        break;
      case "refused":
        this.error = errorTextKey(outcome.error);
        await this.readIt();
        break;
      case "unsigned":
        this.error = unsignedTextKey(outcome);
        break;
      case "no_answer":
        this.error = "error.retryable";
    }
    this.isTrying = false;
    await this.updateComplete;
    await this.renderRoot.querySelector("vilicus-confirm-resume")?.focusTitle();
  };
  /** Everything is stopped, and the server could not store that: once more, so that it lasts. */
  storeIt = async () => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = await stopEverything();
    await this.readIt();
    this.isTrying = false;
  };
  goBack = async () => {
    this.asked = null;
    this.error = null;
    await this.readIt();
    await this.focusTitle();
  };
  render() {
    const { asked, inForce } = this;
    return b2`
      <div role="status">
        ${inForce === void 0 ? A : b2`<h2 tabindex="-1">${text("stop.title")}</h2>
              <p>${text("stopped.explanation")}</p>`}
      </div>
      ${asked === null ? A : b2`<section>
            <vilicus-confirm-resume
              .asked=${asked.stepUp}
              .lifts=${asked.lifts}
              @confirmed=${this.readIt}
            ></vilicus-confirm-resume>
            <button type="button" @click=${this.goBack}>${text("sink.back")}</button>
          </section>`}
      ${inForce === void 0 || asked !== null ? A : this.shown(inForce)}
    `;
  }
  shown(inForce) {
    const { since, is_kept: isKept, may_lift: mayLift } = inForce;
    return b2`<section>
      ${since === void 0 ? A : b2`<p>${text("stopped.since", { when: new Date(since) })}</p>`}
      <p>${text("stopped.people")}</p>
      ${isKept ? A : b2`<p class="wrong">${text("stopped.not_kept")}</p>
            <button type="button" ?disabled=${this.isTrying} @click=${this.storeIt}>${text("stopped.again")}</button>`}
      ${this.error === null ? A : b2`<p class="wrong" role="alert">${text(this.error)}</p>`}
      ${mayLift ? b2`<p>${text("stopped.before")}</p>
            ${isKept ? b2`<p>${text("stopped.who")}</p>` : A}
            <button type="button" class="other" ?disabled=${this.isTrying} @click=${() => this.begin(inForce.switch)}>
              ${text("stopped.resume")}
            </button>` : isKept || this.isAdmin ? b2`<p>${text(this.isAdmin ? "stopped.not_yours.admin" : "stopped.not_yours")}</p>` : (
      // The server may not have said who the reader is.
      A
    )}
    </section>`;
  }
};
customElements.define("vilicus-kill-switch-notice", KillSwitchNotice);

// src/member-list.ts
var MemberList = class extends Component {
  static properties = {
    members: { state: true },
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
      }
      ul {
        margin: 1.25rem 0;
        padding: 0;
        list-style: none;
      }
      li {
        margin-bottom: 1.25rem;
      }
      li p {
        margin: 0.25rem 0 0;
      }
      .apart {
        color: var(--accent-text);
        font-weight: 600;
      }
      .wrong {
        margin: 0.75rem 0 0;
        color: var(--accent-text);
      }
    `
  ];
  stopListening;
  gone = new AbortController();
  /** Counts the readings: an answer that another one overtook is not shown. */
  readings = 0;
  constructor() {
    super();
    this.members = null;
    this.error = null;
    this.isTrying = false;
  }
  connectedCallback() {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(() => void this.readAgain());
    void this.readThem();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.stopListening?.();
    this.gone.abort();
  }
  readThem = async () => {
    if (this.isTrying) {
      return;
    }
    this.readings += 1;
    const { readings } = this;
    this.isTrying = true;
    const outcome = await read(routes.members, isMemberList);
    this.isTrying = false;
    if (readings !== this.readings) {
      return;
    }
    switch (outcome.kind) {
      case "answered":
        this.members = outcome.answer.members;
        this.error = null;
        break;
      case "refused":
        this.error = errorTextKey(outcome.error);
        break;
      case "unsigned":
        this.error = unsignedTextKey(outcome);
        break;
      case "no_answer":
        this.error = "error.retryable";
    }
  };
  /** Reads them by itself. Where no answer comes, what is on the screen stays. */
  async readAgain() {
    const outcome = await readAgain(this.gone.signal, routes.members, isMemberList);
    if (outcome.kind === "answered") {
      this.readings += 1;
      this.members = outcome.answer.members;
      this.error = null;
    }
  }
  render() {
    return b2`
      <h1 tabindex="-1">${text("members.title")}</h1>
      <p>${text("members.explanation")}</p>
      ${this.members === null ? A : this.listed(this.members)}
      <div role="status">${this.error === null ? A : b2`<p class="wrong">${text(this.error)}</p>`}</div>
      ${this.error === null ? A : b2`<button type="button" ?disabled=${this.isTrying} @click=${this.readThem}>${text("action.again")}</button>`}
    `;
  }
  listed(members) {
    if (members.length === 0) {
      return b2`<p>${text("members.none")}</p>`;
    }
    return b2`<ul>
      ${members.map(
      (one) => b2`<li>
          <vilicus-foreign-text .foreign=${{ foreign: one.name }}></vilicus-foreign-text>
          <p>${text(one.is_unlocked ? "members.unlocked" : "members.locked")}</p>
          ${one.is_waiting ? b2`<p>${text("members.waiting")}</p>` : A}
          <p class=${one.is_suspended ? "apart" : ""}>${text(one.is_suspended ? "members.suspended" : "members.active")}</p>
        </li>`
    )}
    </ul>`;
  }
};
customElements.define("vilicus-member-list", MemberList);

// src/pair-number.ts
var GROUP2 = 4;
function codeDigits(typed) {
  const digits = typed.replaceAll(/[ -]/g, "");
  return digits.length === pairing.codeLength && /^[0-9]+$/.test(digits) ? digits : null;
}
function sentDigits(digits) {
  return digits.slice(0, pairing.sentLength);
}
async function numberOf(digits, key) {
  const code = new TextEncoder().encode(digits);
  const under = await crypto.subtle.importKey("raw", code, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", under, numberBytes(bytesFromBase64Url(key)));
  const number = new DataView(mac).getBigUint64(0) % 10n ** BigInt(pairing.numberLength);
  const all = number.toString().padStart(pairing.numberLength, "0");
  const groups = Array.from({ length: pairing.numberLength / GROUP2 }, (_2, at) => all.slice(at * GROUP2, (at + 1) * GROUP2));
  return groups.join(" ");
}

// src/pair.ts
var ASK_MS = 2e3;
var Pair = class extends Component {
  static properties = {
    error: { state: true },
    isBusy: { state: true },
    shown: { state: true },
    isPairedAlready: { state: true }
  };
  static styles = [controls, steps];
  /** The key of the last try, which is brought again with the same code: its answer may have been lost. */
  last = null;
  next;
  constructor() {
    super();
    this.error = null;
    this.isBusy = false;
    this.shown = null;
    this.isPairedAlready = false;
  }
  connectedCallback() {
    super.connectedCallback();
    void this.lookAtOwn();
    this.askLater();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    clearTimeout(this.next);
  }
  async lookAtOwn() {
    const own = await ownDevices();
    this.isPairedAlready = own.kind === "read" && own.devices.member !== void 0;
  }
  giveCode = async (submit) => {
    submit.preventDefault();
    const field = this.renderRoot.querySelector("input");
    if (this.isBusy || field === null) {
      return;
    }
    const digits = codeDigits(field.value);
    if (digits === null) {
      field.value = "";
      this.error = "pair.code.mistyped";
    } else {
      this.isBusy = true;
      this.error = await this.bring(digits);
      this.isBusy = false;
    }
    await this.updateComplete;
    if (this.shown === null) {
      field.focus();
    } else {
      this.renderRoot.querySelector("h2")?.focus();
    }
  };
  /** Brings a key of this browser with the code, and says what kept it from it. */
  async bring(digits) {
    const refused = await keepsAnything();
    if (refused !== null) {
      return pairErrorKey(refused);
    }
    const sent = sentDigits(digits);
    const made = this.last?.sent === sent ? this.last : { sent, device: await newDevice(new TextEncoder().encode(sent)) };
    this.last = made;
    const { key, proof } = made.device;
    const brought = await change(
      routes.openPairing,
      { code: sent, device_key: key, device_proof: proof },
      isPendingDevice
    );
    if (brought.kind !== "answered") {
      return pairErrorKey(brought);
    }
    this.shown = { made, id: brought.answer.device, number: await numberOf(digits, key) };
    this.askLater();
    return null;
  }
  askLater() {
    clearTimeout(this.next);
    if (this.shown !== null && this.isConnected) {
      this.next = setTimeout(() => {
        void this.ask();
      }, ASK_MS);
    }
  }
  async ask() {
    const { shown } = this;
    if (shown === null) {
      return;
    }
    const asked = await read(routes.pairing, isPairingState, shown.id);
    if (asked.kind !== "answered" || asked.answer.kind === "waiting") {
      this.askLater();
      return;
    }
    this.shown = null;
    this.last = null;
    if (asked.answer.kind === "over") {
      this.error = "pair.over";
    } else if (await this.keep(shown, asked.answer.value.user_handle)) {
      forgetTest("member");
      this.dispatchEvent(new Event("made"));
      return;
    } else {
      this.error = "pair.not_kept";
    }
    await this.updateComplete;
    this.renderRoot.querySelector("input")?.focus();
  }
  async keep({ made, id }, userHandle) {
    try {
      await made.device.keep("member", { id, userHandle });
      return true;
    } catch {
      return false;
    }
  }
  render() {
    return this.shown === null ? this.code() : this.number(this.shown.number);
  }
  number(number) {
    return b2`
      <h2 tabindex="-1">${text("pair.number")}</h2>
      <p class="number">${text("pair.number.words", { number })}</p>
      <p>${text("pair.number.refused")}</p>
      <p class="quiet">${text("pair.number.waiting")}</p>
    `;
  }
  code() {
    return b2`
      <p><strong>${text("pair.never_here")}</strong></p>
      <p>${text("pair.keeps")}</p>
      ${this.isPairedAlready ? b2`<p>${text("pair.paired_already")}</p>` : A}
      <h2>${text("pair.passkey")}</h2>
      <p>${text("pair.passkey.needed")}</p>
      <ul>
        <li>${text("pair.passkey.synchronised")}</li>
        <li>${text("pair.passkey.phone")}</li>
        <li>${text("pair.passkey.security_key")}</li>
        <li>${text("pair.passkey.elsewhere")}</li>
      </ul>
      <h2>${text("pair.steps")}</h2>
      <ol>
        <li>${text("setup.step.command")} <code>${text("pair.command")}</code></li>
        <li>${text("pair.step.passphrase")}</li>
        <li>${text("pair.step.code", { minutes: pairing.codeMinutes })}</li>
      </ol>
      <form @submit=${this.giveCode}>
        <label for="code">${text("pair.code")}</label>
        <input
          id="code"
          type="text"
          inputmode="numeric"
          autocomplete="off"
          spellcheck="false"
          aria-describedby="said"
          aria-invalid=${this.error === null ? "false" : "true"}
        />
        <div id="said" class="said" role="status">${this.said()}</div>
        <button type="submit" ?disabled=${this.isBusy}>${text("pair.give")}</button>
      </form>
    `;
  }
  said() {
    if (this.isBusy) {
      return b2`<p class="quiet">${text("pair.trying")}</p>`;
    }
    return this.error === null ? b2`<p class="quiet">${text("pair.code.hint")}</p>` : b2`<p class="wrong">${text(this.error)}</p>`;
  }
};
customElements.define("vilicus-pair", Pair);

// src/reenroll.ts
var isOver = (failure) => failure.kind === "refused" && ["setup.session_ended", "unlock.tries_used"].includes(failure.error.code);
var turnedIn = (ticked, one) => new Set(ticked.has(one) ? [...ticked].filter((other) => other !== one) : [...ticked, one]);
var isElsewhere = (failure) => failure.kind === "refused" && failure.error.code === "gateway.not_found";
var Reenroll = class extends ByToken {
  static properties = {
    ...ByToken.properties,
    state: { state: true },
    hasKey: { state: true },
    isPairedAlready: { state: true },
    keptPasskeys: { state: true },
    keptDevices: { state: true }
  };
  static styles = [
    controls,
    steps,
    i`
      input[type=password] {
        box-sizing: border-box;
        width: 100%;
        min-height: 2.75rem;
        margin-top: 0.375rem;
        padding: 0.5rem 0.75rem;
        border: 1px solid var(--quiet);
        border-radius: 0.375rem;
        background: var(--surface);
        color: var(--ink);
        font: 1.0625rem / 1.5 ui-monospace, monospace;
      }
      input[type=checkbox] {
        flex: none;
        width: 1.125rem;
        height: 1.125rem;
        margin: 0;
        accent-color: var(--accent);
      }
      .choice span span {
        display: block;
      }
    `
  ];
  words = {
    commandKey: "reenroll.command",
    codeKey: "reenroll.step.passphrase",
    stepKey: "reenroll.step.token",
    labelKey: "reenroll.token",
    mistypedKey: "reenroll.token.mistyped",
    makeKey: "reenroll.passkey.make"
  };
  /** When the time is over, by the clock of this device. */
  overAt = 0;
  /** What this browser is as a device before the last step, whose key goes as the new one takes its place. */
  former;
  constructor() {
    super();
    this.state = null;
    this.hasKey = false;
    this.isPairedAlready = false;
    this.keptPasskeys = /* @__PURE__ */ new Set();
    this.keptDevices = /* @__PURE__ */ new Set();
  }
  connectedCallback() {
    super.connectedCallback();
    void this.lookAtOwn();
  }
  async lookAtOwn() {
    this.isPairedAlready = (await memberHere()).kind === "enrolled";
    if (!await hasComingBack()) {
      return;
    }
    const outcome = await read(routes.reenrollment, isReenrollment);
    if (this.state !== null) {
      return;
    }
    if (outcome.kind === "answered") {
      await this.goTo(outcome.answer);
      await this.showStep();
    } else if (isOver(outcome)) {
      try {
        await forgetComingBack();
      } catch {
      }
    }
  }
  /** Shows what the Core says comes next. */
  async goTo(state) {
    this.overAt = Date.now() + state.seconds_left * 1e3;
    const own = await ownDevices();
    this.former = own.kind === "read" ? own.devices.member?.id : void 0;
    this.hasKey = state.step.kind === "done" ? await settleComingBack() : await hasComingBack();
    this.keptPasskeys = /* @__PURE__ */ new Set();
    this.keptDevices = /* @__PURE__ */ new Set();
    this.state = state;
    this.isOpen = true;
  }
  async showStep() {
    await this.updateComplete;
    this.renderRoot.querySelector(this.isOpen ? "h2" : "#token")?.focus();
  }
  async whatKeptShut(code) {
    const outcome = await change(routes.openReenrollment, { code }, isReenrollment);
    if (outcome.kind === "answered") {
      forgetTest("member");
      await this.goTo(outcome.answer);
      return null;
    }
    const begun = mayHaveOpened(outcome) ? await read(routes.reenrollment, isReenrollment) : outcome;
    if (begun.kind !== "answered") {
      return reenrollErrorKey(keptShut(outcome, begun));
    }
    await this.goTo(begun.answer);
    return null;
  }
  /** Says what became of a step that was not answered as it should be, and where the Core is now if that may be elsewhere. */
  async failed(failure) {
    this.error = reenrollErrorKey(failure);
    if (isOver(failure)) {
      this.close();
      return;
    }
    if (failure.kind !== "refused" && failure.kind !== "no_answer") {
      return;
    }
    const isAtLast = this.state?.step.kind === "keep";
    if (!isAtLast && !isElsewhere(failure) && !isInDoubt(failure)) {
      return;
    }
    const before = this.state?.step.kind;
    const now = await read(routes.reenrollment, isReenrollment);
    if (now.kind !== "answered") {
      if (isOver(now)) {
        this.error = reenrollErrorKey(now);
        this.close();
      }
      return;
    }
    await this.goTo(now.answer);
    if (isElsewhere(failure)) {
      this.error = isAtLast && now.answer.step.kind === "keep" ? "reenroll.keep.changed" : null;
    } else if (isInDoubt(failure) && now.answer.step.kind !== before) {
      this.error = null;
    }
  }
  close() {
    this.state = null;
    this.isOpen = false;
  }
  /** Runs a step, and shows the one that is next then. */
  async run(step) {
    if (this.isBusy) {
      return;
    }
    this.isBusy = true;
    this.error = null;
    const outcome = await step();
    if (outcome.kind === "answered") {
      await this.goTo(outcome.answer);
    } else {
      await this.failed(outcome);
    }
    this.isBusy = false;
  }
  prove = async (submit) => {
    submit.preventDefault();
    const field = this.renderRoot.querySelector("#passphrase");
    if (field === null || this.isBusy) {
      return;
    }
    const passphrase = field.value;
    field.value = "";
    await this.run(() => change(routes.proveReenrollment, { passphrase }, isReenrollment));
    await this.updateComplete;
    if (this.state?.step.kind === "passphrase") {
      field.focus();
    } else {
      await this.showStep();
    }
  };
  make = async () => {
    const { state } = this;
    if (this.isBusy || state === null) {
      return;
    }
    const not = {};
    await this.run(async () => {
      const made = await makeComingBack(state.name);
      if (made.kind === "held" || made.kind === "other_member") {
        not.why = made.kind === "held" ? "reenroll.passkey.held" : "reenroll.passkey.other_member";
        return { kind: "not_given" };
      }
      return made;
    });
    if (not.why !== void 0) {
      this.error = not.why;
    }
    if (this.error === null) {
      await this.showStep();
    }
  };
  destinationIsKept = async () => {
    await this.run(() => read(routes.reenrollment, isReenrollment));
    await this.showStep();
  };
  isEnded = async () => {
    this.error = "reenroll.ended";
    this.close();
    await this.showStep();
  };
  storeAll = async (submit) => {
    submit.preventDefault();
    const kept2 = { passkeys: [...this.keptPasskeys], devices: [...this.keptDevices] };
    await this.run(() => change(routes.completeReenrollment, kept2, isReenrollment));
    await this.showStep();
  };
  goOn = () => {
    this.dispatchEvent(new Event("made"));
  };
  beforeToken() {
    return b2`
      <p>${text("reenroll.never_first")}</p>
      ${this.isPairedAlready ? b2`<p>${text("reenroll.paired_already")}</p>` : A}
    `;
  }
  beforehand() {
    const isAgain = this.state?.step.kind !== "passkey";
    return b2`
      <h2 tabindex="-1">${text("reenroll.passkey", { name: this.state?.name ?? "" })}</h2>
      ${this.timeLeft()}
      ${isAgain ? b2`<p>${text("reenroll.passkey.again")}</p>` : A}
      <ul>
        <li>${text("reenroll.passkey.elsewhere")}</li>
        <li>${text("reenroll.passkey.browser")}</li>
        <li>${text("setup.admin.device")}</li>
      </ul>
    `;
  }
  timeLeft() {
    return b2`<vilicus-time-left .overAt=${this.overAt} .overKey=${"reenroll.time_over"}></vilicus-time-left>`;
  }
  isPasskeyNext() {
    const kind = this.state?.step.kind;
    return kind === "passkey" || (kind === "destination" || kind === "keep") && !this.hasKey;
  }
  otherStep() {
    const { state } = this;
    switch (state?.step.kind) {
      case "passphrase":
        return this.passphrase(state.name);
      case "destination":
        return this.destination(state.step.value);
      case "keep":
        return this.choice(state.step.value);
      case "done":
        return this.done();
      default:
        return b2``;
    }
  }
  destination({ stored, server }) {
    return b2`
      <h2 tabindex="-1">${text("reenroll.destination")}</h2>
      ${this.timeLeft()}
      <p>${text("reenroll.destination.explanation")}</p>
      ${this.wrong()}
      <vilicus-setup-destination
        .isComingBack=${true}
        .isAgain=${stored !== void 0}
        .offered=${server}
        @kept=${this.destinationIsKept}
        @over=${this.isEnded}
      ></vilicus-setup-destination>
    `;
  }
  wrong() {
    return b2`<div class="said" role="status">${this.error === null ? A : b2`<p class="wrong">${text(this.error)}</p>`}</div>`;
  }
  passphrase(called) {
    return b2`
      <h2 tabindex="-1">${text("reenroll.passphrase", { name: called })}</h2>
      ${this.timeLeft()}
      <p>${text("reenroll.passphrase.explanation")}</p>
      <form @submit=${this.prove}>
        <label for="passphrase">${text("enroll.passphrase.field")}</label>
        <input id="passphrase" type="password" required autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="said" />
        <div id="said" class="said" role="status">
          ${this.isBusy ? b2`<p class="quiet">${text("unlock.trying")}</p>` : this.error === null ? A : b2`<p class="wrong">${text(this.error)}</p>`}
        </div>
        <button type="submit" ?disabled=${this.isBusy}>${text("recovery.token.give")}</button>
      </form>
    `;
  }
  /** What stays. Nothing is ticked before the member does it. */
  choice({ passkeys, devices }) {
    const others2 = devices.filter(({ id }) => id !== this.former);
    return b2`
      <h2 tabindex="-1">${text("reenroll.keep")}</h2>
      ${this.timeLeft()}
      <p>${text("reenroll.keep.explanation")}</p>
      <form @submit=${this.storeAll}>
        ${passkeys.length === 0 ? A : b2`<fieldset>
              <legend>${text("profile.passkeys")}</legend>
              ${passkeys.map((one, place) => this.passkeyBefore(one, place))}
            </fieldset>`}
        ${others2.length === 0 ? A : b2`<fieldset>
              <legend>${text("devices.title")}</legend>
              ${others2.map((one, place) => this.deviceBefore(one, place))}
            </fieldset>`}
        ${others2.length === devices.length ? A : b2`<p>${text("reenroll.keep.this")}</p>`}
        ${passkeys.length + devices.length === 0 ? b2`<p>${text("reenroll.keep.nothing")}</p>` : A}
        <p>${text("reenroll.keep.sessions")}</p>
        <div class="said" role="status">
          ${this.isBusy ? b2`<p class="quiet">${text("reenroll.trying")}</p>` : this.error === null ? A : b2`<p class="wrong">${text(this.error)}</p>`}
        </div>
        <button type="submit" ?disabled=${this.isBusy}>${text("reenroll.finish")}</button>
      </form>
    `;
  }
  passkeyBefore(one, place) {
    const { credential } = one;
    const turned = () => {
      this.keptPasskeys = turnedIn(this.keptPasskeys, credential);
    };
    return b2`
      <label class="choice" for=${`passkey-${place}`}>
        <input
          id=${`passkey-${place}`}
          type="checkbox"
          .checked=${this.keptPasskeys.has(credential)}
          ?disabled=${this.isBusy}
          @change=${turned}
        />
        <span>
          <span>${text("profile.passkey.since", { when: new Date(one.registered_at) })}</span>
          <span>${text(one.is_synced ? "profile.passkey.synced" : "profile.passkey.bound")}</span>
          <span class="quiet">
            ${one.signed_in_at === void 0 ? text("profile.passkey.unused") : text("profile.passkey.used", { when: new Date(one.signed_in_at) })}
          </span>
        </span>
      </label>
    `;
  }
  deviceBefore(one, place) {
    const turned = () => {
      this.keptDevices = turnedIn(this.keptDevices, one.id);
    };
    return b2`
      <label class="choice" for=${`device-${place}`}>
        <input
          id=${`device-${place}`}
          type="checkbox"
          .checked=${this.keptDevices.has(one.id)}
          ?disabled=${this.isBusy}
          @change=${turned}
        />
        <span>
          <span>${text("devices.paired", { when: new Date(one.paired_at) })}</span>
          <span class="quiet">
            ${one.signed_in_at === void 0 ? text("devices.unused") : text("devices.signed_in_at", { when: new Date(one.signed_in_at) })}
          </span>
        </span>
      </label>
    `;
  }
  done() {
    if (!this.hasKey) {
      return b2`
        <h2 tabindex="-1">${text("reenroll.done")}</h2>
        <p class="wrong">${text("reenroll.done.not_kept")}</p>
      `;
    }
    return b2`
      <h2 tabindex="-1">${text("reenroll.done")}</h2>
      <p>${text("reenroll.done.explanation")}</p>
      <p>${text("reenroll.done.former")}</p>
      <button type="button" @click=${this.goOn}>${text("reenroll.done.sign_in")}</button>
    `;
  }
};
customElements.define("vilicus-reenroll", Reenroll);

// src/check.ts
function checkErrorKey(failure) {
  switch (failure.kind) {
    case "known_browser":
      return "check.known_browser";
    case "not_given":
      return "check.not_given";
    case "other_address":
      return "passkey.other_address";
    case "no_passkeys":
      return "passkey.none";
    // None of these is a request of a session.
    case "unsigned":
    case "no_answer":
      return "error.gateway.core_unavailable";
    case "refused":
      return failure.error.code === "login.refused" ? "check.refused" : errorTextKey(failure.error);
  }
}

// src/passkey-check.ts
var PasskeyCheck = class extends Component {
  static properties = {
    error: { state: true },
    isBusy: { state: true },
    number: { state: true }
  };
  static styles = [
    controls,
    steps,
    i`
      .number {
        font: 600 2.5rem / 1.3 ui-monospace, monospace;
      }
    `
  ];
  constructor() {
    super();
    this.error = null;
    this.isBusy = false;
    this.number = null;
  }
  askForPasskey = async () => {
    if (this.isBusy) {
      return;
    }
    this.isBusy = true;
    this.error = null;
    const checked = await checkPasskey();
    this.isBusy = false;
    if (checked.kind === "answered") {
      this.number = checked.answer.number;
    } else {
      this.error = checkErrorKey(checked);
    }
  };
  render() {
    return b2`
      <div class="said" role="status">${this.said()}</div>
      ${this.number === null ? b2`<button type="button" ?disabled=${this.isBusy} @click=${this.askForPasskey}>${text("check.use")}</button>` : A}
    `;
  }
  said() {
    if (this.isBusy) {
      return b2`<p class="quiet">${text("passkey.asking")}</p>`;
    }
    if (this.number !== null) {
      return b2`
        <p>${text("check.number")}</p>
        <p class="number">${text("setup.number.words", { number: this.number })}</p>
        <p>${text("check.number.for_whom")}</p>
      `;
    }
    return this.error === null ? b2`` : b2`<p class="wrong">${text(this.error)}</p>`;
  }
};
customElements.define("vilicus-passkey-check", PasskeyCheck);

// src/setup-secret.ts
var TEXTS2 = {
  backup: {
    showing: "setup.secret.show",
    warning: "setup.secret.once",
    typing: "setup.secret.type",
    in_doubt: "setup.secret.in_doubt"
  },
  member: {
    showing: "enroll.secret.show",
    warning: "enroll.secret.once",
    typing: "enroll.secret.type",
    in_doubt: "enroll.secret.in_doubt"
  },
  next: {
    showing: "enroll.secret.show",
    warning: "passphrase.paper.once",
    typing: "enroll.secret.type",
    in_doubt: "error.retryable"
  }
};
var SetupSecret = class extends Component {
  static properties = {
    member: {},
    next: { attribute: false },
    whenWritten: { attribute: false },
    shown: { state: true },
    isWritten: { state: true },
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    steps,
    i`
      .secret {
        margin: 1.25rem 0;
        padding: 0.75rem;
        border: 1px solid var(--quiet);
        border-radius: 0.375rem;
        background: var(--surface);
        font: 1.25rem / 1.7 ui-monospace, monospace;
        overflow-wrap: anywhere;
      }
    `
  ];
  constructor() {
    super();
    this.next = void 0;
    this.whenWritten = () => void 0;
    this.shown = null;
    this.isWritten = false;
    this.error = null;
    this.isTrying = false;
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.shown = null;
  }
  begin = async () => {
    if (this.isTrying) {
      return;
    }
    if (this.next !== void 0) {
      this.shown = this.next;
      await this.showFrom("h2");
      return;
    }
    this.isTrying = true;
    this.error = null;
    const route = this.member === void 0 ? routes.beginBackupSecret : routes.beginRecoverySecret;
    const outcome = await read(route, isShownSecret);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.shown = outcome.answer;
      this.isWritten = false;
      await this.showFrom("h2");
      return;
    }
    this.error = isInDoubt(outcome) ? "error.retryable" : this.errorKey(outcome);
  };
  errorKey(outcome) {
    return this.member === void 0 ? secretErrorKey(outcome) : enrollStepErrorKey(outcome);
  }
  putOnPaper = () => this.turn(true);
  showAgain = () => this.turn(false);
  turn(isWritten) {
    this.isWritten = isWritten;
    this.error = null;
    return this.showFrom(isWritten ? "input" : "h2");
  }
  async showFrom(selector) {
    await this.updateComplete;
    this.renderRoot.querySelector(selector)?.focus();
  }
  giveGroups = async (submit) => {
    submit.preventDefault();
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const groups = Array.from(this.renderRoot.querySelectorAll("input"), (field) => field.value);
    if (this.next !== void 0) {
      await this.giveOfNext(groups);
      return;
    }
    const route = this.member === void 0 ? routes.confirmBackupSecret : routes.confirmRecoverySecret;
    const outcome = await change(route, { groups }, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.shown = null;
      this.dispatchEvent(new Event("kept"));
      return;
    }
    if (outcome.kind === "refused" && outcome.error.code === "setup.secret_over") {
      this.shown = null;
    }
    this.error = isInDoubt(outcome) ? this.texts().in_doubt : this.errorKey(outcome);
    await this.showFrom("input");
  };
  async giveOfNext(groups) {
    const outcome = await change(routes.confirmNewRecoverySecret, { groups }, isStepUpPrompt);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.shown = null;
      this.whenWritten(outcome.answer);
      return;
    }
    if (outcome.kind === "refused" && outcome.error.code === "setup.secret_over") {
      this.shown = null;
      this.dispatchEvent(new Event("over"));
      return;
    }
    this.error = isInDoubt(outcome) ? this.texts().in_doubt : secretErrorKey(outcome);
    await this.showFrom("input");
  }
  texts() {
    if (this.next !== void 0) {
      return TEXTS2.next;
    }
    return this.member === void 0 ? TEXTS2.backup : TEXTS2.member;
  }
  render() {
    return b2`
      ${this.shownStep()}
      <div class="said" role="status">${this.said()}</div>
    `;
  }
  shownStep() {
    if (this.shown === null) {
      return b2`
        ${this.member === void 0 ? this.beforeBackup() : this.next === void 0 ? this.beforeMember(this.member) : this.beforeNext(this.member)}
        <button type="button" ?disabled=${this.isTrying} @click=${this.begin}>${text(this.texts().showing)}</button>
      `;
    }
    return this.isWritten ? this.asked(this.shown) : this.secret(this.shown);
  }
  beforeBackup() {
    return b2`
      <ul>
        <li>${text("setup.secret.paper")}</li>
        <li>${text("setup.secret.what_for")}</li>
        <li>${text("setup.secret.not_admin_code")}</li>
      </ul>
    `;
  }
  /**
   * Whoever set the instance up has two papers by now. Which one is which, what each opens and where it goes is said
   * before the third is written, since nobody finds that out from the papers later.
   */
  beforeMember(ofWhom) {
    return b2`
      <h2>${text("enroll.papers.new")}</h2>
      <ul>
        <li>${text("enroll.papers.new.head")} <strong>${text("enroll.papers.new.title", { name: ofWhom })}</strong></li>
        <li>${text("enroll.papers.new.opens")}</li>
        <li>${text("enroll.papers.new.place")}</li>
      </ul>
      <h2>${text("enroll.papers.before")}</h2>
      <p>${text("enroll.papers.before.explanation")}</p>
      <ul>
        <li>
          <strong>${text("enroll.papers.backup.title")}</strong>
          ${text("enroll.papers.backup")}
        </li>
        <li>
          <strong>${text("enroll.papers.admin.title")}</strong>
          ${text("enroll.papers.admin")}
        </li>
      </ul>
    `;
  }
  /** The paper there is is good until the change is confirmed, and for nothing after that. */
  beforeNext(ofWhom) {
    return b2`
      <h1 tabindex="-1">${text("passphrase.paper")}</h1>
      <p>${text("passphrase.paper.why")}</p>
      <ul>
        <li>${text("enroll.papers.new.head")} <strong>${text("enroll.papers.new.title", { name: ofWhom })}</strong></li>
        <li>${text("enroll.papers.new.opens")}</li>
        <li>${text("enroll.papers.new.place")}</li>
        <li>${text("passphrase.paper.former")}</li>
      </ul>
    `;
  }
  secret({ secret }) {
    return b2`
      <h2 tabindex="-1">${this.member === void 0 ? text("setup.secret.write") : text("enroll.papers.new.title", { name: this.member })}</h2>
      <p class="secret" translate="no">${text("setup.secret.words", { secret })}</p>
      <p>${text(this.texts().warning)}</p>
      <button type="button" @click=${this.putOnPaper}>${text("setup.secret.written")}</button>
    `;
  }
  asked({ groups }) {
    return b2`
      <form @submit=${this.giveGroups}>
        <h2>${text(this.texts().typing)}</h2>
        ${groups.map(
      (group) => b2`<p>
            <label>
              ${text("setup.secret.group", { group })}
              <input type="text" required autocomplete="off" autocapitalize="characters" spellcheck="false" />
            </label>
          </p>`
    )}
        <button ?disabled=${this.isTrying}>${text("setup.secret.confirm")}</button>
        <button type="button" @click=${this.showAgain}>${text("setup.secret.see_again")}</button>
      </form>
    `;
  }
  said() {
    if (this.isTrying) {
      return b2`<p class="quiet">${text("setup.secret.trying")}</p>`;
    }
    return this.error === null ? b2`` : b2`<p class="wrong">${text(this.error)}</p>`;
  }
};
customElements.define("vilicus-setup-secret", SetupSecret);

// src/change-passphrase.ts
var ENDS = {
  done: "passphrase.done",
  not_done: "passphrase.not_done",
  in_doubt: "passphrase.in_doubt"
};
var ENDS_OF_KEYS = {
  done: "passphrase.done.keys",
  not_done: "passphrase.not_done.keys",
  in_doubt: "passphrase.in_doubt.keys"
};
var ConfirmPassphrase = class extends Confirm {
  actionName = "member.change_passphrase";
  understand(parameters) {
    const field = fieldsOf(parameters, ["wrapper", "with_keys"]);
    bytesOf(field("wrapper"));
    const withKeys = field("with_keys");
    if (typeof withKeys !== "boolean") {
      throw new RangeError("it does not say whether the keys change");
    }
    return { withKeys };
  }
  describe({ withKeys }) {
    return b2`
      <p>${text("passphrase.confirm")}</p>
      ${withKeys ? b2`<p>${text("passphrase.confirm.keys")}</p>
            <p>${text("passphrase.confirm.locks")}</p>` : A}
      <p>${text("private.confirm.told")}</p>
    `;
  }
  describeEnd({ withKeys }, end) {
    return b2`<p>${withKeys ? text(ENDS_OF_KEYS[end]) : text(ENDS[end])}</p>`;
  }
};
customElements.define("vilicus-confirm-passphrase", ConfirmPassphrase);
var LOCKED = ["unlock.needed", "unlock.locked_meanwhile"];
function fieldOf(code) {
  if (code === "passphrase.no_room" || code === "passphrase.not_admitted") {
    return null;
  }
  return code === "unlock.passphrase" ? "current" : code.startsWith("passphrase.") ? "chosen" : null;
}
var ChangePassphrase = class extends Component {
  static properties = {
    member: { attribute: false },
    isLocked: { attribute: false },
    whenOver: { attribute: false },
    isKnown: { state: true },
    isSeen: { state: true },
    secret: { state: true },
    asked: { state: true },
    error: { state: true },
    wrong: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    steps,
    i`
      input[type=password] {
        box-sizing: border-box;
        width: 100%;
        min-height: 2.75rem;
        margin-top: 0.375rem;
        padding: 0.5rem 0.75rem;
        border: 1px solid var(--quiet);
        border-radius: 0.375rem;
        background: var(--surface);
        color: var(--ink);
        font: 1.0625rem / 1.5 ui-monospace, monospace;
      }
    `
  ];
  constructor() {
    super();
    this.member = "";
    this.isLocked = false;
    this.whenOver = () => void 0;
    this.isKnown = null;
    this.isSeen = false;
    this.secret = null;
    this.asked = null;
    this.error = null;
    this.wrong = null;
    this.isTrying = false;
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.secret = null;
  }
  updated(changed) {
    if (changed.has("isLocked") && this.isLocked && this.asked === null && !this.isTrying) {
      this.whenOver("passphrase.over");
    }
  }
  /** Has a reader begin at the title of the step. */
  async focusTitle() {
    await this.updateComplete;
    const step = this.renderRoot.querySelector("vilicus-confirm-passphrase, vilicus-setup-secret");
    await step?.updateComplete;
    (step ?? this).renderRoot.querySelector("h1")?.focus();
  }
  turn = () => {
    this.isSeen = !this.isSeen;
  };
  takeUnknown = () => {
    this.isKnown = false;
  };
  takeKnown = () => {
    this.isKnown = true;
  };
  give = async (submit) => {
    submit.preventDefault();
    if (this.isTrying) {
      return;
    }
    if (this.isKnown === null) {
      this.error = "passphrase.known.choose";
      return;
    }
    const fields = ["current", "chosen", "again"].map((id) => this.renderRoot.querySelector(`#${id}`));
    const [current = "", chosen = "", again = ""] = fields.map((field) => field?.value);
    if (chosen !== again) {
      this.error = "enroll.passphrase.differ";
      this.wrong = "chosen";
      fields[1]?.focus();
      return;
    }
    this.isTrying = true;
    this.isSeen = false;
    this.error = null;
    this.wrong = null;
    const outcome = await change(routes.changePassphrase, { current, chosen, with_keys: this.isKnown }, isPassphraseNext);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      const { answer } = outcome;
      if (answer.kind === "confirmed") {
        this.asked = answer.value;
      } else {
        this.secret = answer.value;
      }
      await this.focusTitle();
      return;
    }
    const code = outcome.kind === "refused" ? outcome.error.code : "";
    if (LOCKED.includes(code)) {
      this.whenOver("passphrase.over");
      return;
    }
    if (code === "unlock.tries_used" || code === "session.unproven") {
      this.dispatchEvent(new Event(code === "session.unproven" ? "unproven" : "exhausted"));
      return;
    }
    this.error = outcome.kind === "no_answer" ? "error.retryable" : passphraseErrorKey(outcome);
    this.wrong = fieldOf(code);
    await this.updateComplete;
    (this.wrong === "chosen" ? fields[1] : fields[0])?.focus();
  };
  paperIsWritten = async (asked) => {
    this.secret = null;
    this.asked = asked;
    await this.focusTitle();
  };
  /** The new paper is good for nothing, what was typed is gone, and nothing changed. */
  startAgain = async () => {
    this.secret = null;
    this.asked = null;
    this.error = "passphrase.paper.over";
    await this.updateComplete;
    this.renderRoot.querySelector(".said")?.focus();
  };
  done = () => {
    this.dispatchEvent(new Event("changed"));
  };
  render() {
    if (this.asked !== null) {
      return b2`<vilicus-confirm-passphrase
        .asked=${this.asked}
        @confirmed=${this.done}
      ></vilicus-confirm-passphrase>`;
    }
    if (this.secret !== null) {
      return b2`<vilicus-setup-secret
        .member=${this.member}
        .next=${this.secret}
        .whenWritten=${this.paperIsWritten}
        @over=${this.startAgain}
      ></vilicus-setup-secret>`;
    }
    const type = this.isSeen ? "text" : "password";
    return b2`
      <form @submit=${this.give}>
        <h1 tabindex="-1">${text("passphrase.title")}</h1>
        <fieldset>
          <legend>${text("passphrase.known")}</legend>
          <label class="choice">
            <input type="radio" name="known" ?checked=${this.isKnown === false} @change=${this.takeUnknown} />
            <span>${text("passphrase.known.no")}</span>
          </label>
          <label class="choice">
            <input type="radio" name="known" ?checked=${this.isKnown === true} @change=${this.takeKnown} />
            <span>${text("passphrase.known.yes")}</span>
          </label>
        </fieldset>
        ${this.isKnown === true ? b2`<ul>
              <li>${text("passphrase.keys.why")}</li>
              <li>${text("passphrase.keys.paper")}</li>
              <li>${text("passphrase.keys.locks")}</li>
              <li>${text("passphrase.keys.copies")}</li>
            </ul>` : A}
        ${this.isKnown === false ? b2`<p class="quiet">${text("passphrase.known.no.keys")}</p>` : A}
        <p>
          <label for="current">${text("passphrase.current")}</label>
          <input id="current" type=${type} required aria-invalid=${this.wrong === "current"} autocomplete="off" autocapitalize="none" spellcheck="false" />
        </p>
        <h2>${text("passphrase.next")}</h2>
        <ul>
          <li>${text("enroll.passphrase.method")}</li>
          <li>${text("enroll.passphrase.own")}</li>
          <li>${text("enroll.passphrase.browser")}</li>
        </ul>
        <p>
          <label for="chosen">${text("passphrase.chosen")}</label>
          <input id="chosen" type=${type} required aria-invalid=${this.wrong === "chosen"} autocomplete="new-password" autocapitalize="none" spellcheck="false" />
        </p>
        <p>
          <label for="again">${text("enroll.passphrase.again")}</label>
          <input id="again" type=${type} required autocomplete="new-password" autocapitalize="none" spellcheck="false" />
        </p>
        <div class="said" role="status" tabindex="-1">${this.said()}</div>
        <button ?disabled=${this.isTrying}>${text("enroll.passphrase.give")}</button>
        <button type="button" class="other" @click=${this.turn}>
          ${this.isSeen ? text("enroll.passphrase.hide") : text("enroll.passphrase.see")}
        </button>
      </form>
    `;
  }
  said() {
    if (this.isTrying) {
      return b2`<p class="quiet">${text("setup.secret.trying")}</p>`;
    }
    return this.error === null ? b2`` : b2`<p class="wrong">${text(this.error)}</p>`;
  }
};
customElements.define("vilicus-change-passphrase", ChangePassphrase);

// src/profile.ts
var LANGUAGES2 = { fr: "enroll.language.french", en: "enroll.language.english" };
var kindOf = (isSynced) => isSynced ? "profile.passkey.synced" : "profile.passkey.bound";
var ADDED = {
  done: "profile.add.done",
  not_done: "profile.add.not_done",
  in_doubt: "profile.add.in_doubt"
};
var REMOVED = {
  done: "profile.remove.done",
  not_done: "profile.remove.not_done",
  in_doubt: "profile.remove.in_doubt"
};
var ConfirmPasskey = class extends Confirm {
  static properties = {
    ...Confirm.properties,
    made: { attribute: false }
  };
  actionName = "member.add_passkey";
  constructor() {
    super();
    this.made = void 0;
  }
  understand(parameters) {
    const field = fieldsOf(parameters, ["credential", "public_key", "user_handle", "sign_count", "backup_eligible", "backed_up"]);
    const isSynced = field("backup_eligible");
    if (typeof isSynced !== "boolean" || base64UrlFromBytes(bytesOf(field("credential"))) !== this.made) {
      throw new RangeError("it is not the passkey that was made");
    }
    return { isSynced };
  }
  describe({ isSynced }) {
    return b2`
      <p>${text("profile.add.confirm")}</p>
      <p>${text(kindOf(isSynced))}</p>
      <p>${text("profile.add.confirm.with")}</p>
      <p>${text("private.confirm.told")}</p>
    `;
  }
  describeEnd(_added, end) {
    return b2`<p>${text(ADDED[end])}</p>`;
  }
};
customElements.define("vilicus-confirm-passkey", ConfirmPasskey);
var ConfirmPasskeyRemoval = class extends Confirm {
  static properties = {
    ...Confirm.properties,
    held: { attribute: false }
  };
  actionName = "member.remove_passkey";
  constructor() {
    super();
    this.held = void 0;
  }
  understand(parameters) {
    const credential = base64UrlFromBytes(bytesOf(fieldsOf(parameters, ["credential"])("credential")));
    const one = this.held?.find((held) => held.credential === credential);
    if (one === void 0) {
      throw new RangeError("it is none of the passkeys that were shown");
    }
    return one;
  }
  describeEnd(_one, end) {
    return b2`<p>${text(REMOVED[end])}</p>`;
  }
  describe(one) {
    return b2`
      <p>${text("profile.remove.confirm")}</p>
      <p><strong>${text("profile.passkey.since", { when: new Date(one.registered_at) })}</strong></p>
      <p>
        ${one.signed_in_at === void 0 ? text("profile.passkey.unused") : text("profile.passkey.used", { when: new Date(one.signed_in_at) })}
      </p>
      <p>${text("profile.remove.confirm.sessions")}</p>
      <p>${text("profile.remove.confirm.with")}</p>
      <p>${text("private.confirm.told")}</p>
    `;
  }
};
customElements.define("vilicus-confirm-passkey-removal", ConfirmPasskeyRemoval);
function reasonOf7(outcome) {
  switch (outcome.kind) {
    case "refused":
      return errorTextKey(outcome.error);
    case "unsigned":
      return unsignedTextKey(outcome);
    case "no_answer":
      return "error.retryable";
    case "held":
      return "profile.add.held";
    case "not_given":
      return "setup.admin.not_given";
    case "other_address":
      return "passkey.other_address";
    case "no_passkeys":
      return "passkey.none";
  }
}
var OwnAccount = class extends Component {
  static properties = {
    member: { attribute: false },
    own: { attribute: false },
    whenTold: { attribute: false },
    follow: { attribute: false },
    profile: { state: true },
    doing: { state: true },
    error: { state: true },
    note: { state: true },
    isLeftOver: { state: true },
    isTrying: { state: true },
    chosen: { state: true }
  };
  static styles = [
    controls,
    steps,
    i`
      ul.passkeys {
        padding: 0;
        list-style: none;
      }
      ul.passkeys li {
        margin-bottom: 1.25rem;
      }
    `
  ];
  stopListening;
  gone = new AbortController();
  constructor() {
    super();
    this.member = void 0;
    this.own = void 0;
    this.whenTold = async () => void 0;
    this.follow = void 0;
    this.profile = null;
    this.doing = null;
    this.error = null;
    this.note = null;
    this.isLeftOver = false;
    this.isTrying = false;
    this.chosen = null;
  }
  connectedCallback() {
    super.connectedCallback();
    this.gone = new AbortController();
    this.stopListening = whenChanged(this.hear);
    void this.readIt();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    this.stopListening?.();
    this.gone.abort();
  }
  /** Whether something was begun that is lost if this goes: what is typed, or half on paper, or asked of a passkey. */
  get isUnderWay() {
    return this.doing !== null || this.isTrying;
  }
  async readIt() {
    const outcome = await read(routes.profile, isProfile);
    if (outcome.kind === "answered") {
      this.profile = outcome.answer;
    } else if (outcome.kind === "refused" && outcome.error.code === "session.unproven") {
      this.dispatchEvent(new Event("unproven"));
    } else {
      this.error = reasonOf7(outcome);
    }
  }
  /** Another page changed something. What does not come leaves what is shown as it is. */
  hear = async ({ everything, records }) => {
    if (this.isUnderWay || !(everything || records.some(({ id }) => id === this.own))) {
      return;
    }
    const outcome = await readAgain(this.gone.signal, routes.profile, isProfile);
    if (outcome.kind === "answered" && !this.isUnderWay) {
      this.profile = outcome.answer;
    }
  };
  /** Asks for something that is to be confirmed then. */
  async begin(ask2) {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    this.note = null;
    this.isLeftOver = false;
    const begun = await ask2();
    this.isTrying = false;
    if ("asked" in begun) {
      await this.turnTo(begun);
      return;
    }
    this.error = reasonOf7(begun);
    await this.updateComplete;
    this.renderRoot.querySelector(".said")?.focus();
  }
  add = () => this.begin(async () => {
    const { outcome, credential } = await makeAnother(this.member?.name, this.gone.signal);
    if (outcome.kind === "answered") {
      return { kind: "adding", asked: outcome.answer, made: credential };
    }
    this.isLeftOver = credential !== void 0;
    return outcome;
  });
  takeAway = ({ credential }) => this.begin(async () => {
    const outcome = await change(routes.removePasskey, { credential }, isStepUpPrompt);
    return outcome.kind === "answered" ? { kind: "removing", asked: outcome.answer } : outcome;
  });
  changePassphrase = () => this.turnTo({ kind: "passphrase" });
  changeDestination = () => this.turnTo({ kind: "destination" });
  async turnTo(doing) {
    this.doing = doing;
    this.error = null;
    this.note = null;
    this.isLeftOver = false;
    await this.updateComplete;
    const step = this.renderRoot.querySelector(
      "vilicus-confirm-passkey, vilicus-confirm-passkey-removal, vilicus-change-passphrase"
    );
    await step?.updateComplete;
    (step ?? this).renderRoot.querySelector("h1")?.focus();
  }
  /** Back to the account, which says what there is now and nothing of what there was. */
  goBack = async () => {
    this.profile = null;
    await this.turnTo(null);
    await this.readIt();
  };
  hasChanged = () => {
    this.dispatchEvent(new Event("changed"));
  };
  destinationIsKept = async () => {
    this.hasChanged();
    await this.goBack();
    this.note = "profile.destination.changed";
  };
  /** The passphrase was wrong too often, and a passkey is due: that is for the page around this. */
  isExhausted = () => {
    this.doing = null;
    this.dispatchEvent(new Event("exhausted"));
  };
  /** So is one, since the member was away: what they typed has to be typed again. */
  isUnproven = () => {
    this.doing = null;
    this.dispatchEvent(new Event("unproven"));
  };
  isOver = async (why) => {
    this.dispatchEvent(new Event("over"));
    await this.goBack();
    this.error = why;
  };
  async setSpoken(chosen) {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.chosen = chosen;
    this.error = null;
    this.note = null;
    const outcome = await change(routes.setLanguage, { language: chosen }, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      await this.whenTold(outcome.answer);
    } else {
      this.error = reasonOf7(outcome);
      if (isInDoubt(outcome)) {
        this.hasChanged();
      }
    }
    this.chosen = null;
  }
  render() {
    return this.doing === null ? this.account() : this.done(this.doing);
  }
  done(doing) {
    switch (doing.kind) {
      case "adding":
        return b2`<vilicus-confirm-passkey .asked=${doing.asked} .made=${doing.made} @confirmed=${this.hasChanged}></vilicus-confirm-passkey>
          ${this.wayBack()}`;
      case "removing":
        return b2`<vilicus-confirm-passkey-removal
            .asked=${doing.asked}
            .held=${this.profile?.passkeys}
            @confirmed=${this.hasChanged}
          ></vilicus-confirm-passkey-removal>
          ${this.wayBack()}`;
      case "passphrase":
        return b2`<vilicus-change-passphrase
            .member=${this.member?.name ?? ""}
            .isLocked=${this.member?.unlocked_minutes === void 0}
            .whenOver=${this.isOver}
            @changed=${this.hasChanged}
            @unproven=${this.isUnproven}
            @exhausted=${this.isExhausted}
          ></vilicus-change-passphrase>
          ${this.wayBack()}`;
      case "destination":
        return b2`<h1 tabindex="-1">${text("alerts.change")}</h1>
          <p>${text("alerts.change.explanation")}</p>
          <vilicus-setup-destination
            .ofMember=${this.member !== void 0}
            .isOnAccount=${true}
            @kept=${this.destinationIsKept}
          ></vilicus-setup-destination>
          ${this.wayBack()}`;
    }
  }
  wayBack() {
    return b2`<button type="button" class="other" @click=${this.goBack}>${text("profile.back")}</button>`;
  }
  account() {
    const { profile, member } = this;
    return b2`
      <h1 tabindex="-1">${text("profile.title")}</h1>
      <div class="said" role="status" tabindex="-1">
        ${this.isTrying ? b2`<p class="quiet">${text("profile.trying")}</p>` : A}
        ${this.error === null ? A : b2`<p class="wrong">${text(this.error)}</p>`}
        ${this.note === null ? A : b2`<p>${text(this.note)}</p>`}
        ${this.isLeftOver ? b2`<p>${text("profile.add.not_done")}</p>` : A}
      </div>
      ${profile === null ? A : b2`${this.passkeys(profile)} ${member === void 0 ? A : this.passphrase(member)}
          ${this.destination(profile.destination)}`}
      ${member === void 0 ? A : this.spoken()}
    `;
  }
  passkeys({ passkeys, devices }) {
    return b2`
      <h2>${text("profile.passkeys")}</h2>
      ${passkeys.length === 1 ? b2`<p><strong>${text("notice.one_passkey")}</strong></p><p>${text(whyAnotherPasskey(this.member === void 0))}</p>` : A}
      <ul class="passkeys">
        ${passkeys.map(
      (one, place) => b2`<li>
            <strong id=${`passkey-${place}`}>${text("profile.passkey.since", { when: new Date(one.registered_at) })}</strong>
            <p>${text(kindOf(one.is_synced))}</p>
            <p class="quiet">
              ${one.signed_in_at === void 0 ? text("profile.passkey.unused") : text("profile.passkey.used", { when: new Date(one.signed_in_at) })}
            </p>
            ${passkeys.length === 1 ? A : b2`<button
                  type="button"
                  class="other"
                  aria-describedby=${`passkey-${place}`}
                  ?disabled=${this.isTrying}
                  @click=${() => this.takeAway(one)}
                >
                  ${text("profile.passkey.remove")}
                </button>`}
          </li>`
    )}
      </ul>
      <p>${text("profile.add.how")}</p>
      <button type="button" ?disabled=${this.isTrying} @click=${this.add}>${text("profile.add")}</button>
      <p class="quiet">${text("profile.devices", { devices })}</p>
      ${this.member === void 0 ? A : b2`<p><a href="/devices" @click=${this.follow}>${text("devices.title")}</a></p>`}
    `;
  }
  passphrase({ unlocked_minutes, has_household }) {
    if (!has_household) {
      return b2`
        <h2>${text("enroll.passphrase.field")}</h2>
        <p>${text("profile.passphrase.not_admitted")}</p>
        <p>${text("profile.passphrase.not_admitted.meanwhile")}</p>
      `;
    }
    return b2`
      <h2>${text("enroll.passphrase.field")}</h2>
      ${unlocked_minutes === void 0 ? b2`<p>${text("profile.passphrase.locked")}</p>` : b2`<p>${text("profile.passphrase")}</p>
            <button type="button" class="other" @click=${this.changePassphrase}>${text("passphrase.title")}</button>`}
    `;
  }
  destination(own) {
    return b2`
      <h2>${text("profile.destination")}</h2>
      ${own === void 0 ? b2`<p>${text("profile.destination.none")}</p>` : b2`<p>${text("profile.destination.server")}</p>
            <vilicus-foreign-text .foreign=${{ foreign: own.host }}></vilicus-foreign-text>
            <p class="quiet">${text("profile.destination.since", { when: new Date(own.confirmed_at) })}</p>
            ${own.is_failing ? b2`<p class="wrong">${text("profile.destination.failing")}</p>` : A}`}
      <button type="button" class="other" @click=${this.changeDestination}>${text("alerts.change")}</button>
    `;
  }
  spoken() {
    return b2`
      <fieldset>
        <legend>${text("enroll.language")}</legend>
        ${languages.map(
      (one) => b2`<label class="choice">
            <input
              type="radio"
              name="language"
              .checked=${one === (this.chosen ?? language())}
              ?disabled=${this.isTrying}
              @change=${() => this.setSpoken(one)}
            />
            <span>${text(LANGUAGES2[one])}</span>
          </label>`
    )}
      </fieldset>
      <p class="quiet">${text("profile.language.everywhere")}</p>
    `;
  }
};
customElements.define("vilicus-profile", OwnAccount);

// src/replace-code.ts
var ConfirmReplacing = class extends Confirm {
  actionName = "administrator.replace_code";
  understand(parameters) {
    fieldsOf(parameters, []);
    return null;
  }
  describe() {
    return b2`
      <p>${text("replace.confirm")}</p>
      <p>${text("replace.works_until")}</p>
      <p>${text("private.confirm.told")}</p>
    `;
  }
};
customElements.define("vilicus-confirm-replacing", ConfirmReplacing);
var ReplaceCode = class extends Component {
  static properties = {
    asked: { state: true },
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [controls, steps];
  constructor() {
    super();
    this.asked = null;
    this.error = null;
    this.isTrying = false;
  }
  ask = async () => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    const outcome = await read(routes.replaceRecoveryCode, isStepUpPrompt);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.asked = outcome.answer;
    } else {
      this.error = secretErrorKey(outcome);
    }
  };
  done = () => {
    this.dispatchEvent(new Event("kept"));
  };
  render() {
    if (this.asked !== null) {
      return b2`<vilicus-confirm-replacing .asked=${this.asked} @confirmed=${this.done}></vilicus-confirm-replacing>`;
    }
    return b2`
      <ul>
        <li>${text("replace.works_until")}</li>
        <li>${text("replace.server")}</li>
        <li>${text("replace.hand")}</li>
      </ul>
      <div class="said" role="status">
        ${this.error === null ? b2`` : b2`<p class="wrong">${text(this.error)}</p>`}
      </div>
      <button type="button" ?disabled=${this.isTrying} @click=${this.ask}>${text("replace.ask")}</button>
    `;
  }
};
customElements.define("vilicus-replace-code", ReplaceCode);

// src/setup-admin.ts
var SetupAdmin = class extends Component {
  static properties = {
    error: { state: true },
    isMaking: { state: true }
  };
  static styles = [controls, steps];
  constructor() {
    super();
    this.error = null;
    this.isMaking = false;
  }
  make = async () => {
    if (this.isMaking) {
      return;
    }
    this.isMaking = true;
    this.error = null;
    this.error = await this.whatFailed();
    this.isMaking = false;
    if (this.error === null) {
      this.dispatchEvent(new Event("made"));
    }
  };
  /** Makes it. What went wrong, or `null`. */
  async whatFailed() {
    const made = await makeAdministrator();
    if (made.kind === "answered") {
      return null;
    }
    return await this.isStored(made) ? null : administratorErrorKey(made);
  }
  /** Whether the instance has its administrator although this browser was not told so. The sign-in then says whose. */
  async isStored(failure) {
    const mayBe = failure.kind === "refused" ? isInDoubt(failure) || failure.error.code === "gateway.not_found" : failure.kind === "no_answer";
    if (!mayBe) {
      return false;
    }
    const instance = await read(routes.instance, isInstanceState);
    return instance.kind === "answered" && instance.answer.bootstrap_complete;
  }
  render() {
    return b2`
      <h2>${text("setup.admin.before")}</h2>
      <ul>
        <li>${text("setup.admin.browser")}</li>
        <li>${text("setup.admin.device")}</li>
        <li>${text("setup.admin.server")}</li>
      </ul>
      <div class="said" role="status">${this.said()}</div>
      <button type="button" ?disabled=${this.isMaking} @click=${this.make}>${text("setup.admin.make")}</button>
    `;
  }
  said() {
    if (this.isMaking) {
      return b2`<p class="quiet">${text("passkey.asking")}</p>`;
    }
    return this.error === null ? b2`` : b2`<p class="wrong">${text(this.error)}</p>`;
  }
};
customElements.define("vilicus-setup-admin", SetupAdmin);

// src/setup-policy.ts
var LOOKS = 10;
var LOOK_MS = 500;
async function isAskingAllowed(host) {
  for (let look = 0; look < LOOKS; look += 1) {
    if (await isInPolicy(` https://${host};`)) {
      return true;
    }
    await new Promise((resolve) => {
      setTimeout(() => {
        resolve();
      }, LOOK_MS);
    });
  }
  return false;
}
async function isInPolicy(source) {
  try {
    const page = await fetch("/", { cache: "no-store" });
    return page.headers.get("content-security-policy")?.includes(source) ?? false;
  } catch {
    return false;
  }
}

// src/setup-check.ts
var TOLD_MS = 200;
var FINDINGS = {
  behind_proxy: "setup.finding.behind_proxy",
  ready: "setup.finding.ready",
  missing: "setup.finding.missing",
  incomplete: "setup.finding.incomplete",
  unreadable: "setup.finding.unreadable",
  other_key: "setup.finding.other_key",
  other_name: "setup.finding.other_name",
  expired: "setup.finding.expired",
  not_yet_valid: "setup.finding.not_yet_valid",
  chain_incomplete: "setup.finding.chain_incomplete",
  refused: "setup.finding.refused"
};
var SetupCheck = class extends Component {
  static properties = {
    chosen: { attribute: false },
    error: { state: true },
    isChecking: { state: true }
  };
  static styles = [controls, steps];
  /** The policy of this page kept it from asking. */
  isStopped = false;
  constructor() {
    super();
    this.error = null;
    this.isChecking = false;
  }
  connectedCallback() {
    super.connectedCallback();
    document.addEventListener("securitypolicyviolation", this.stopped);
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    document.removeEventListener("securitypolicyviolation", this.stopped);
  }
  stopped = () => {
    this.isStopped = true;
  };
  /** The browser says that it stopped a request after it failed it, and in no order that is declared. */
  stopIsTold() {
    return new Promise((resolve) => {
      setTimeout(() => {
        resolve();
      }, TOLD_MS);
    });
  }
  rename = () => {
    this.dispatchEvent(new Event("renaming"));
  };
  runCheck = async () => {
    if (this.isChecking) {
      return;
    }
    this.isChecking = true;
    this.error = null;
    this.error = await this.takeName();
    this.isChecking = false;
    if (this.error === null) {
      this.dispatchEvent(new Event("named"));
    }
  };
  /** Checks the name, and gives it to the instance if this browser reaches it so. What went wrong, or `null`. */
  async takeName() {
    const setup = await read(routes.setup, isSetupState);
    if (setup.kind !== "answered") {
      return nameErrorKey(setup);
    }
    const { answer } = setup;
    if (answer.kind !== "name_chosen") {
      return answer.kind === "named" ? null : "error.setup.session_ended";
    }
    this.chosen = answer.value;
    const { name: host, can_be_checked: canBeChecked } = this.chosen;
    if (!canBeChecked || !await isAskingAllowed(host)) {
      return "setup.check.not_yet";
    }
    const reached = await readAtName(host, routes.setupMark, isSetupMark);
    if (reached.kind !== "answered") {
      await this.stopIsTold();
      if (this.isStopped) {
        location.reload();
      }
      return markErrorKey(reached);
    }
    const { mark } = reached.answer;
    const confirmed = await change(routes.confirmName, { name: host, mark }, isSetupState);
    return confirmed.kind === "answered" ? null : nameErrorKey(confirmed);
  }
  render() {
    const { name: host, certificate_source: source, certificate } = this.chosen;
    return b2`
      <p><strong>${text("setup.address", { host })}</strong></p>
      <button type="button" class="other" ?disabled=${this.isChecking} @click=${this.rename}>
        ${text("setup.name.another")}
      </button>
      <h2>${text("setup.certificate")}</h2>
      ${source === "proxy" ? this.proxySteps() : this.fileSteps()}
      <div class="said" role="status">${certificate ? this.finding(certificate) : A}</div>
      <h2>${text("setup.check")}</h2>
      <p>${text("setup.check.explanation")}</p>
      ${source === "proxy" ? b2`<p>${text("setup.check.proxy")}</p>` : A}
      <p>${text("setup.check.browser")}</p>
      <p>${text("setup.check.device", { host })}</p>
      <div class="said" role="status">${this.said()}</div>
      <button type="button" ?disabled=${this.isChecking} @click=${this.runCheck}>${text("setup.check.run")}</button>
    `;
  }
  fileSteps() {
    return b2`
      <p>${text("setup.files.explanation")}</p>
      <ol>
        <li>${text("setup.files.certificate")} <code>${text("setup.command.certificate")}</code></li>
        <li>${text("setup.files.key")} <code>${text("setup.command.key")}</code></li>
        <li>${text("setup.files.restart")} <code>${text("setup.command.gateway")}</code></li>
      </ol>
      <p>${text("setup.files.renewal")}</p>
    `;
  }
  proxySteps() {
    return b2`
      <ul>
        <li>${text("setup.proxy.ports")}</li>
        <li>${text("setup.proxy.host")}</li>
        <li>${text("setup.proxy.closed")}</li>
      </ul>
      <p>${text("setup.proxy.guide")}</p>
    `;
  }
  finding(finding) {
    if (finding.kind !== "ready") {
      const mood = finding.kind === "behind_proxy" ? "quiet" : "wrong";
      return b2`<p class=${mood}>${text(FINDINGS[finding.kind])}</p>`;
    }
    const { valid_until: until, has_own_authority: isOwn } = finding.value;
    return b2`
      <p>${text("setup.finding.ready", { until: dateFromTimestamp(until) })}</p>
      ${isOwn ? b2`<p>${text("setup.finding.own_authority")}</p>` : A}
    `;
  }
  said() {
    if (this.isChecking) {
      return b2`<p class="quiet">${text("setup.checking")}</p>`;
    }
    return this.error === null ? b2`` : b2`<p class="wrong">${text(this.error)}</p>`;
  }
};
customElements.define("vilicus-setup-check", SetupCheck);

// src/setup-code.ts
var SetupCode = class extends Component {
  static properties = {
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [controls, steps];
  constructor() {
    super();
    this.error = null;
    this.isTrying = false;
  }
  giveCode = async (submit) => {
    submit.preventDefault();
    const field = this.renderRoot.querySelector("input");
    if (this.isTrying || field === null) {
      return;
    }
    this.isTrying = true;
    const outcome = await change(routes.openSetup, { code: field.value }, isSetupState);
    const isOpened = outcome.kind === "answered" || mayHaveOpened(outcome) && await this.hasTheSetup();
    this.isTrying = false;
    if (outcome.kind === "answered" || isOpened) {
      this.dispatchEvent(new Event("opened"));
      return;
    }
    this.error = codeErrorKey(outcome);
    await this.updateComplete;
    field.focus();
  };
  async hasTheSetup() {
    const setup = await read(routes.setup, isSetupState);
    return setup.kind === "answered" && setup.answer.kind !== "code_needed";
  }
  render() {
    return b2`
      ${isAtName() ? this.stepsAtName() : b2`${this.atHand()}${this.stepsAtAddress()}`}
      <form @submit=${this.giveCode}>
        <label for="code">${text("setup.code")}</label>
        <input
          id="code"
          type="text"
          autocomplete="off"
          autocapitalize="characters"
          spellcheck="false"
          aria-describedby="said"
          aria-invalid=${this.error === null ? "false" : "true"}
        />
        <div id="said" class="said" role="status">${this.said()}</div>
        <button type="submit" ?disabled=${this.isTrying}>${text("setup.open_it")}</button>
      </form>
    `;
  }
  /** What the end of the setup asks for is said at its beginning. */
  atHand() {
    return b2`
      <h2>${text("setup.hand")}</h2>
      <ul>
        <li>${text("setup.hand.name")}</li>
        <li>${text("setup.hand.device")}</li>
        <li>${text("setup.hand.phone")}</li>
        <li>${text("setup.hand.paper")}</li>
      </ul>
    `;
  }
  /** The browser took the certificate of the name, so there is nothing to compare. */
  stepsAtName() {
    return b2`
      <ol>
        <li>${text("setup.step.command")} <code>${text("setup.command.token")}</code></li>
        <li>${text("setup.step.code")}</li>
      </ol>
    `;
  }
  stepsAtAddress() {
    return b2`
      <ol>
        <li>${text("setup.step.command")} <code>${text("setup.command.status")}</code></li>
        <li>
          <span>${text("setup.step.fingerprint")}</span>
          <details>
            <summary>${text("setup.fingerprint.how")}</summary>
            <p>${text("setup.fingerprint.where")}</p>
            <p>${text("setup.fingerprint.compare")}</p>
            <p>${text("setup.fingerprint.chrome")}</p>
            <p>${text("setup.fingerprint.firefox")}</p>
          </details>
        </li>
        <li>${text("setup.step.code")}</li>
      </ol>
    `;
  }
  said() {
    if (this.isTrying) {
      return b2`<p class="quiet">${text("setup.trying")}</p>`;
    }
    return this.error === null ? b2`<p class="quiet">${text("setup.code.hint")}</p>` : b2`<p class="wrong">${text(this.error)}</p>`;
  }
};
customElements.define("vilicus-setup-code", SetupCode);

// src/setup-name.ts
var SetupName = class extends Component {
  static properties = {
    typed: { state: true },
    from: { state: true },
    error: { state: true },
    isSending: { state: true }
  };
  static styles = [controls, steps];
  constructor() {
    super();
    this.typed = null;
    this.from = "files";
    this.error = null;
    this.isSending = false;
  }
  takeTyped = () => {
    const field = this.renderRoot.querySelector("input");
    this.typed = field === null || field.value.trim() === "" ? null : understood(field.value);
    this.error = null;
  };
  takeFiles = () => {
    this.from = "files";
  };
  takeProxy = () => {
    this.from = "proxy";
  };
  choose = async (submit) => {
    submit.preventDefault();
    if (this.isSending) {
      return;
    }
    const { typed, from } = this;
    if (typed?.kind === "name") {
      this.isSending = true;
      const body = { name: typed.host, certificate_source: from };
      const outcome = await change(routes.chooseName, body, isSetupState);
      if (outcome.kind === "answered") {
        if (await isAskingAllowed(typed.host)) {
          location.reload();
        } else {
          this.dispatchEvent(new Event("chosen"));
        }
        return;
      }
      this.isSending = false;
      this.error = nameErrorKey(outcome);
    } else {
      this.error = typed?.why ?? "error.setup.name_refused";
    }
    await this.updateComplete;
    this.renderRoot.querySelector("input")?.focus();
  };
  render() {
    return b2`
      <form @submit=${this.choose}>
        <label for="name">${text("setup.name")}</label>
        <input
          id="name"
          type="text"
          autocomplete="off"
          autocapitalize="none"
          spellcheck="false"
          aria-describedby="said"
          aria-invalid=${this.error === null ? "false" : "true"}
          @input=${this.takeTyped}
        />
        <div id="said" class="said" role="status">${this.said()}</div>
        <details>
          <summary>${text("setup.names.which")}</summary>
          <h2>${text("setup.names.dns")}</h2>
          <p>${text("setup.names.dns.explanation")}</p>
          <h2>${text("setup.names.private")}</h2>
          <p>${text("setup.names.private.explanation")}</p>
          <p>${text("setup.names.private.android")}</p>
          <p>${text("setup.names.private.listen")}</p>
          <h2>${text("setup.names.authority")}</h2>
          <p>${text("setup.names.authority.explanation")}</p>
        </details>
        <fieldset>
          <legend>${text("setup.source")}</legend>
          <label class="choice" for="files">
            <input id="files" type="radio" name="source" ?checked=${this.from === "files"} @change=${this.takeFiles} />
            <span>${text("setup.source.files")}</span>
          </label>
          <label class="choice" for="proxy">
            <input id="proxy" type="radio" name="source" ?checked=${this.from === "proxy"} @change=${this.takeProxy} />
            <span>${text("setup.source.proxy")}</span>
          </label>
          <p class="quiet">
            ${this.from === "proxy" ? text("setup.source.proxy.explanation") : text("setup.source.files.explanation")}
          </p>
        </fieldset>
        <h2>${text("setup.name.before")}</h2>
        <ul>
          <li>${text("setup.name.keep")}</li>
          <li>${text("setup.name.https")}</li>
          <li>${text("setup.name.others")}</li>
          <li>${text("setup.name.expiry")}</li>
        </ul>
        <button type="submit" ?disabled=${this.isSending}>${text("setup.name.use")}</button>
      </form>
    `;
  }
  said() {
    if (this.error !== null) {
      return b2`<p class="wrong">${text(this.error)}</p>`;
    }
    return this.typed?.kind === "name" ? b2`<p>${text("setup.name.understood", { host: this.typed.host })}</p>` : b2`<p class="quiet">${text("setup.name.hint")}</p>`;
  }
};
customElements.define("vilicus-setup-name", SetupName);

// src/stop-everything.ts
var SLOW_MS = 4e3;
var StopEverything = class extends Component {
  static properties = {
    told: { attribute: false },
    isAsked: { state: true },
    isDone: { state: true },
    isTrying: { state: true },
    isSlow: { state: true },
    error: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
        margin-bottom: 1.5rem;
      }
      button {
        margin-top: 0;
      }
      h2 {
        margin: 0 0 0.75rem;
        font-size: 1.25rem;
        line-height: 1.3;
        overflow-wrap: anywhere;
      }
      .wrong {
        color: var(--accent-text);
      }
    `
  ];
  constructor() {
    super();
    this.told = void 0;
    this.isAsked = false;
    this.isDone = false;
    this.isTrying = false;
    this.isSlow = false;
    this.error = null;
  }
  willUpdate(changed) {
    if (changed.has("told") && this.told !== void 0) {
      this.isDone = false;
    }
  }
  async focusTitle() {
    await this.updateComplete;
    this.renderRoot.querySelector("h2")?.focus();
  }
  ask = async () => {
    this.isAsked = true;
    this.error = null;
    await this.focusTitle();
  };
  keep = async () => {
    this.isAsked = false;
    this.error = null;
    await this.updateComplete;
    this.renderRoot.querySelector("button")?.focus();
  };
  stopAll = async () => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const timer = setTimeout(() => {
      this.isSlow = true;
    }, SLOW_MS);
    this.error = await stopEverything();
    clearTimeout(timer);
    this.isTrying = false;
    this.isSlow = false;
    if (this.error === null) {
      this.isAsked = false;
      this.isDone = true;
      this.dispatchEvent(new Event("locked"));
      await this.focusTitle();
    }
  };
  render() {
    const isStopped = this.told?.isStopped === true;
    return b2`
      <div role="status">
        ${this.isDone && !isStopped ? b2`<h2 tabindex="-1">${text("stop.title")}</h2>
              <p>${text("stop.done")}</p>` : A}
      </div>
      ${isStopped || this.isDone ? A : this.isAsked ? this.question() : this.offer()}
    `;
  }
  offer() {
    return b2`<button type="button" class="other" @click=${this.ask}>${text("stop.open")}</button>`;
  }
  question() {
    const isCommandShown = this.isSlow || this.error !== null && this.error !== "error.kill_switch.not_kept";
    return b2`
      <h2 tabindex="-1">${text("stop.question")}</h2>
      <p>${text("stop.what")}</p>
      <p>${text("stop.back")}</p>
      <div role="status">${this.isTrying ? b2`<p>${text("stop.asking")}</p>` : A}</div>
      ${this.error === null ? A : b2`<p class="wrong" role="alert">${text(this.error)}</p>`}
      ${isCommandShown ? b2`<p>${text("stop.at_server")} <code>${text("stop.command")}</code></p>` : A}
      <button type="button" @click=${this.stopAll}>${text("stop.now")}</button>
      <button type="button" class="other" ?disabled=${this.isTrying} @click=${this.keep}>${text("stop.keep")}</button>
    `;
  }
};
customElements.define("vilicus-stop-everything", StopEverything);

// src/set-language.ts
var served;
function setLanguage(chosen) {
  served ??= language();
  document.documentElement.lang = chosen ?? served;
}

// src/unlock.ts
var PASSKEY_DUE = /* @__PURE__ */ new Map([
  ["unlock.tries_used", "exhausted"],
  ["session.unproven", "unproven"]
]);
var Unlock = class extends Component {
  static properties = {
    proposed: { attribute: false },
    isUnlocked: { attribute: false },
    isOvertaken: { attribute: false },
    whenUnlocked: { attribute: false },
    minutes: { state: true },
    isSeen: { state: true },
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    steps,
    i`
      input[type=password] {
        box-sizing: border-box;
        width: 100%;
        min-height: 2.75rem;
        margin-top: 0.375rem;
        padding: 0.5rem 0.75rem;
        border: 1px solid var(--quiet);
        border-radius: 0.375rem;
        background: var(--surface);
        color: var(--ink);
        font: 1.0625rem / 1.5 ui-monospace, monospace;
      }
    `
  ];
  constructor() {
    super();
    this.proposed = 0;
    this.isUnlocked = false;
    this.isOvertaken = false;
    this.whenUnlocked = () => void 0;
    this.minutes = null;
    this.isSeen = false;
    this.error = null;
    this.isTrying = false;
  }
  turn = () => {
    this.isSeen = !this.isSeen;
  };
  give = async (submit) => {
    submit.preventDefault();
    const field = this.renderRoot.querySelector("#passphrase");
    if (this.isTrying || field === null) {
      return;
    }
    this.isTrying = true;
    this.isSeen = false;
    this.error = null;
    const asked = { passphrase: field.value, minutes: this.minutes ?? this.proposed };
    const outcome = await change(routes.unlock, asked, isSessionState);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      field.value = "";
      this.whenUnlocked(outcome.answer);
      return;
    }
    const due = outcome.kind === "refused" ? PASSKEY_DUE.get(outcome.error.code) : void 0;
    if (due !== void 0) {
      field.value = "";
      this.dispatchEvent(new Event(due));
      return;
    }
    if (outcome.kind === "refused" && outcome.error.code === "unlock.locked_meanwhile") {
      this.dispatchEvent(new Event("overtaken"));
    } else {
      this.error = isInDoubt(outcome) ? "unlock.in_doubt" : unlockErrorKey(outcome);
    }
    await this.updateComplete;
    field.focus();
  };
  render() {
    return b2`
      <form @submit=${this.give}>
        <p>
          <label for="passphrase">${text("enroll.passphrase.field")}</label>
          <input
            id="passphrase"
            type=${this.isSeen ? "text" : "password"}
            required
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
          />
        </p>
        <p class="quiet">${text("enroll.passphrase.browser")}</p>
        <fieldset>
          <legend>${text("unlock.how_long")}</legend>
          ${windowsBeside(this.proposed).map((minutes) => this.choice(minutes))}
        </fieldset>
        <div class="said" role="status">${this.said()}</div>
        <button ?disabled=${this.isTrying}>${this.isUnlocked ? text("unlock.change") : text("unlock.give")}</button>
        <button type="button" class="other" @click=${this.turn}>
          ${this.isSeen ? text("enroll.passphrase.hide") : text("enroll.passphrase.see")}
        </button>
      </form>
    `;
  }
  choice(minutes) {
    const isChosen = minutes === (this.minutes ?? this.proposed);
    const take = () => {
      this.minutes = minutes;
    };
    return b2`
      <label class="choice">
        <input type="radio" name="window" ?checked=${isChosen} @change=${take} />
        <span>
          ${minutes % 60 === 0 ? text("unlock.hours", { hours: minutes / 60 }) : text("unlock.minutes", { minutes })}
          ${minutes === this.proposed ? b2`<span class="quiet">${text("unlock.proposed")}</span>` : A}
        </span>
      </label>
    `;
  }
  said() {
    if (this.isTrying) {
      return b2`<p class="quiet">${text("unlock.trying")}</p>`;
    }
    const said = this.error ?? (this.isOvertaken ? "error.unlock.locked_meanwhile" : null);
    return said === null ? b2`` : b2`<p class="wrong">${text(said)}</p>`;
  }
};
customElements.define("vilicus-unlock", Unlock);

// src/unlocked.ts
var OVER_AGAIN_MS = 1e4;
var Unlocked = class extends Component {
  static properties = {
    windowEnd: { attribute: false },
    isLockedHere: { attribute: false },
    now: { state: true },
    error: { state: true },
    isTrying: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: block;
        border-bottom: 1px solid var(--line);
        background: var(--surface);
      }
      div {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 0.25rem 1rem;
        margin-inline: var(--margin);
        padding-block: 0.5rem;
      }
      p,
      button {
        margin: 0;
      }
      .wrong {
        flex-basis: 100%;
        color: var(--accent-text);
      }
    `
  ];
  next;
  constructor() {
    super();
    this.windowEnd = null;
    this.isLockedHere = false;
    this.now = Date.now();
    this.error = null;
    this.isTrying = false;
  }
  connectedCallback() {
    super.connectedCallback();
    this.tick();
  }
  disconnectedCallback() {
    super.disconnectedCallback();
    clearTimeout(this.next);
  }
  willUpdate(changed) {
    if (changed.has("windowEnd")) {
      this.tick();
    }
  }
  /** Says what is left now, and again as soon as that is something else. */
  tick = () => {
    clearTimeout(this.next);
    this.now = Date.now();
    if (this.windowEnd === null || !this.isConnected) {
      return;
    }
    const isOver2 = leftUntil(this.windowEnd, this.now) === null;
    if (isOver2) {
      this.dispatchEvent(new Event("over"));
    }
    this.next = setTimeout(this.tick, isOver2 ? OVER_AGAIN_MS : nextChange(this.windowEnd, this.now));
  };
  lockNow = async () => {
    if (this.isTrying) {
      return;
    }
    this.isTrying = true;
    this.error = null;
    const outcome = await change(routes.lock, { kind: "own_data" }, isLockScope);
    this.isTrying = false;
    if (outcome.kind === "answered") {
      this.dispatchEvent(new Event("locked"));
      return;
    }
    this.error = isInDoubt(outcome) ? "window.in_doubt" : unlockErrorKey(outcome);
  };
  render() {
    return b2`
      <div>
        <p>${this.whatIsLeft()}</p>
        <button type="button" class="other" ?disabled=${this.isTrying} @click=${this.lockNow}>${text("window.lock")}</button>
        ${this.error === null ? A : b2`<p class="wrong" role="alert">${text(this.error)}</p>`}
      </div>
    `;
  }
  whatIsLeft() {
    if (this.windowEnd === null) {
      return this.isLockedHere ? b2`${text("window.locked_here")}` : b2`${text("window.unknown")}`;
    }
    const left = leftUntil(this.windowEnd, this.now);
    if (left === null) {
      return b2`${text("window.over")}`;
    }
    const { hours, minutes } = left;
    return hours === 0 ? b2`${text("window.left.minutes", { minutes })}` : b2`${text("window.left.hours", { hours, minutes })}`;
  }
};
customElements.define("vilicus-unlocked", Unlocked);

// src/shell.ts
var OFFERS = { sign_out: "action.sign_out", prove: "action.prove" };
var FOLLOWING = [
  "unlock",
  "unlocked",
  "finished",
  "administers",
  "destination_again"
];
var STOPPING = [
  "unlock",
  "unlocked",
  "finished",
  "administers",
  "destination_again",
  "prove"
];
var OWNERS = ["member", "administrator"];
var SIGN_IN = { member: "action.sign_in", administrator: "action.administer" };
function ownersOf({ administrator, member }) {
  if (administrator !== void 0 && member?.isUnsettled) {
    return ["administrator", "member"];
  }
  return OWNERS.filter((owner) => (owner === "member" ? member : administrator) !== void 0);
}
var ADMIN_PAGES = { members: "members.title", private_destinations: "private.title", audit_sink: "sink.title" };
var Shell = class extends Component {
  static properties = {
    page: { state: true },
    instance: { state: true },
    isTrying: { state: true },
    isSigning: { state: true },
    isSilent: { state: true },
    owners: { state: true },
    windowEnd: { state: true },
    isLockedHere: { state: true },
    isChanging: { state: true },
    told: { state: true },
    isOvertaken: { state: true }
  };
  static styles = [
    controls,
    i`
      :host {
        display: flex;
        flex-direction: column;
        min-height: 100dvh;
      }
      .leaving {
        margin-top: 2.5rem;
      }
      header {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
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
      header vilicus-alert-count {
        margin-inline: var(--margin);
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
      .number {
        font: 600 2.5rem / 1.3 ui-monospace, monospace;
      }
      a:focus-visible {
        outline: 0.1875rem solid var(--focus);
        outline-offset: 0.1875rem;
      }
    `
  ];
  /** This browser does not know that its member was enrolled in the end. */
  isUnsettled = false;
  /** How often the member began to sign in or out, or to show who they are, or opened the setup. */
  signings = 0;
  /** Counts the views that were to be shown: one that comes late is not. */
  views = 0;
  /** Root did not confirm yet that the administrator is the operator. */
  isUnconfirmed = false;
  isAsking = false;
  next;
  stopListening;
  gone = new AbortController();
  /** Ends what the page reads by itself once it is one that has nothing of the instance. */
  elsewhere = new AbortController();
  constructor() {
    super();
    this.page = pageAt(location.pathname);
    this.instance = asking;
    this.isTrying = false;
    this.isSigning = false;
    this.owners = [];
    this.windowEnd = void 0;
    this.isLockedHere = false;
    this.isChanging = false;
    this.told = void 0;
    this.isOvertaken = false;
    this.isSilent = this.isOfInstance && performance.now() <= SILENCE_MS2;
  }
  /** What was said of the kill switch goes with the notice that heard it. */
  willUpdate() {
    if (!this.isSignedIn) {
      this.told = void 0;
    }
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
  /** Whether the page has something of the instance, which is asked nothing for another one. */
  get isOfInstance() {
    return !["admin_recovery", "enroll_from_host", "pair", "reenroll", "check", "not_found"].includes(this.page);
  }
  /** Asks for the state of the instance if somebody looks at it, and it is not known or may be over. */
  look(isByItself) {
    const { again } = this.instance;
    const isOpen = this.instance === asking || again === "by_itself" || again === "when_seen";
    if (!isOpen || this.isSigning || document.hidden) {
      return;
    }
    if (this.isOfInstance) {
      void this.ask(isByItself);
    } else if (this.page === "not_found" && !isByItself) {
      void this.askWhatIsUnlocked();
    }
  }
  /** The page that is not there shows of all this only what is unlocked: a member alone has something that may be. */
  async askWhatIsUnlocked() {
    const session = await ownSession();
    if (session?.owner === "member" && this.page === "not_found" && this.isConnected) {
      await this.ask(false);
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
    const view = await this.viewNow(isByItself);
    if (signings === this.signings && !this.wouldInterrupt(view)) {
      await this.present(view);
    }
    this.endSilence();
    this.isAsking = false;
    if (this.instance.again === "by_itself" && this.isConnected && this.isOfInstance) {
      this.next = setTimeout(this.wakeByItself, AGAIN_MS);
    }
    if (this.isTrying) {
      this.isTrying = false;
      await this.updateComplete;
      if (!this.shadowRoot?.activeElement) {
        await this.focusTitle();
      }
    }
  }
  /**
   * Whether `view` would take a change of the account from the screen, with what is typed or half on paper, although nobody
   * said that it is over: Vilicus is away for a moment, or asks for a passkey. What the member does next is told either.
   */
  wouldInterrupt({ again, offer }) {
    const isUnderWay = this.renderRoot.querySelector("vilicus-profile")?.isUnderWay === true;
    return isUnderWay && (again !== "when_seen" || offer === "prove");
  }
  /**
   * What there is to show: of the instance, or once it is known, of the setup or of the session. Nothing but a session
   * has a time that a request of the page itself must not prolong.
   */
  async viewNow(isByItself) {
    const instance = await read(routes.instance, isInstanceState);
    if (instance.kind === "answered") {
      this.isUnconfirmed = instance.answer.is_unconfirmed === true;
    }
    const view = viewOf(instance);
    if (view === notSetUp) {
      const setup = setupView(await read(routes.setup, isSetupState));
      const isSilent = instance.kind === "answered" && instance.answer.is_proxy_silent === true;
      return isSilent ? { ...setup, advice: "setup.proxy_silent" } : setup;
    }
    return view ?? sessionView(await (isByItself ? this.readSessionAgain() : read(routes.session, isSessionState)));
  }
  /**
   * The session may have ended, in another tab for example, and what is unlocked may be locked. When nothing says so,
   * the page stays as it is: a Gateway that is away for a moment takes nothing from the screen.
   */
  lookAgain = async ({ everything, records }) => {
    const { own } = this.instance;
    const isOwn = own !== void 0 && records.some(({ id }) => id === own);
    if (!(everything || isOwn) || this.isSigning) {
      return;
    }
    const { signings } = this;
    const signal = AbortSignal.any([this.gone.signal, this.elsewhere.signal]);
    const view = sessionView(await readAgain(signal, routes.session, isSessionState));
    if (signings === this.signings && view.again === "when_seen" && !this.wouldInterrupt(view)) {
      await this.present(view);
    }
  };
  readSessionAgain() {
    return readAgain(this.gone.signal, routes.session, isSessionState);
  }
  /** What is unlocked is over, or may be, as far as the page knows. The same for an enrollment, which stays when it is not. */
  timeIsOver = () => {
    void this.lookAgain({ everything: true, records: [] });
  };
  /** It is locked. What the page shows else is read, unless the session waits for a passkey and tells nothing. */
  hasLocked = () => {
    this.isLockedHere = true;
    this.windowEnd = this.instance.offer === "prove" ? null : void 0;
    this.timeIsOver();
  };
  hearStopped = async (told) => {
    const button = this.renderRoot.querySelector("vilicus-stop-everything");
    const isAtButton = button !== null && this.shadowRoot?.activeElement === button;
    this.told = told;
    if (told.isStopped && isAtButton) {
      await this.updateComplete;
      await this.renderRoot.querySelector("vilicus-kill-switch-notice")?.focusTitle();
    }
  };
  /** Everything was stopped here, and what the member unlocked is locked with it. */
  hasStopped = () => {
    if (this.windowEnd !== void 0) {
      this.hasLocked();
    }
  };
  /** What was asked for is refused, as the member was locked meanwhile. */
  wasOvertaken = () => {
    this.isOvertaken = true;
    this.timeIsOver();
  };
  changeEnd = async () => {
    this.isChanging = !this.isChanging;
    await this.updateComplete;
    this.renderRoot.querySelector("h2")?.focus();
  };
  /**
   * It is unlocked, or has another end: the answer says all that there is to show. It may be older than a lock from
   * another browser that the page heard of before it, so the page looks once more.
   */
  hasUnlocked = async (answer) => {
    this.isChanging = false;
    await this.showSetup(async () => sessionView({ kind: "answered", answer }));
    this.timeIsOver();
  };
  passkeyIsDue = () => this.showSetup(async () => unproven);
  triesAreUsed = () => this.showSetup(async () => triesUsed);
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
    await this.present(await act());
    this.isSigning = false;
    if (this.instance.again === "by_itself" && this.isConnected) {
      this.next = setTimeout(this.wakeByItself, AGAIN_MS);
    }
    await this.updateComplete;
    await this.focusTitle();
  }
  /** Shows `view`, in the language it is told in, and nothing of it before that. */
  async present(view) {
    this.views += 1;
    const { views } = this;
    if (view.offer === "sign_in") {
      const own = await ownDevices();
      this.owners = own.kind === "read" ? ownersOf(own.devices) : [];
      this.isUnsettled = own.kind === "read" && own.devices.member?.isUnsettled === true;
    }
    if (view.offer === "unlock" || view.offer === "unlocked") {
      await memberIsEnrolled();
    }
    if (view.offer === "finished") {
      await forgetMember();
    }
    const isUnproven = view.offer === "prove";
    const isOfMember = isUnproven && (await ownSession())?.owner === "member";
    if (views !== this.views) {
      return;
    }
    if (isUnproven) {
      this.windowEnd = isOfMember ? this.endStillKnown() : void 0;
    } else {
      this.windowEnd = view.unlockedUntil?.getTime();
      this.isLockedHere = false;
    }
    if (view === unproven && this.instance.offer === "prove") {
      return;
    }
    if (view.offer !== "unlocked") {
      this.isChanging = false;
    }
    if (view.offer !== "unlock") {
      this.isOvertaken = false;
    }
    if (view.language !== void 0) {
      setLanguage(view.language === "of_browser" ? void 0 : view.language);
    }
    this.instance = view;
  }
  /**
   * What is known of the end once the session waits for a passkey, and tells nothing any more. The end that was told is
   * good until it comes: another browser may have set a later one, or unlocked what was locked.
   */
  endStillKnown() {
    const { windowEnd } = this;
    return typeof windowEnd === "number" && leftUntil(windowEnd, Date.now()) !== null ? windowEnd : null;
  }
  signInAs(owner) {
    const viewOfIt = this.isUnconfirmed ? firstSignInView : signInView;
    return this.runSigning(async () => {
      const view = viewOfIt(await signIn(owner));
      const isOneOfTwo = view.offer === void 0 && this.owners.length === OWNERS.length;
      return isOneOfTwo ? { ...view, offer: "sign_in" } : view;
    });
  }
  signInFirst = () => this.signInAs(this.owners[0] ?? "member");
  signInOther = () => this.signInAs(this.owners[1] ?? "administrator");
  prove = () => this.runSigning(async () => proofView(await proveSession()));
  signOut = () => this.runSigning(async () => {
    const ended = await change(routes.logout, { kind: "this_session" }, isLogoutScope);
    return ended.kind === "answered" ? signedOut : sessionView(ended);
  });
  /** A step of the setup is done: the setup says which one is next. */
  setupWentOn = () => this.showSetup(async () => setupView(await read(routes.setup, isSetupState)));
  renameSetup = () => this.showSetup(async () => otherName);
  /** The instance has its name, and the page at the address may be gone already: nothing is asked of it. */
  setupMoved = () => {
    const { chosen } = this.instance;
    return this.showSetup(async () => chosen ? named(chosen.name) : this.instance);
  };
  administratorIsMade = () => this.showSetup(async () => administratorMade);
  /** The page of the recovery is done, and what comes next is that of the instance. */
  administratorIsBack = () => {
    history.pushState(null, "", "/");
    this.page = "home";
    return this.showSetup(async () => administratorBack);
  };
  /**
   * The passkey of a new member is made, this browser is paired, or it is no more: what comes next, the instance says.
   */
  startAgain = () => {
    history.pushState(null, "", "/");
    this.page = "home";
    void this.runSigning(() => this.viewNow(false));
  };
  replaceCode = () => this.showSetup(async () => replaceCode);
  changeDestination = () => this.showSetup(async () => otherDestination);
  enroll = () => this.showSetup(async () => newMember);
  async showSetup(next) {
    this.signings += 1;
    await this.present(await next());
    await this.updateComplete;
    await this.focusTitle();
  }
  runOffer = () => {
    switch (this.instance.offer) {
      case "sign_out":
        return this.signOut();
      case "prove":
        return this.prove();
      default:
        return this.signInFirst();
    }
  };
  /** Shows the page of the address. As after a load, a reader starts at its title, not where the link was. */
  arrive = async () => {
    this.page = pageAt(location.pathname);
    if (!this.isOfInstance) {
      this.elsewhere.abort();
      this.elsewhere = new AbortController();
    }
    this.endSilence();
    this.wake();
    await this.updateComplete;
    await this.focusTitle();
  };
  async focusTitle() {
    const pages2 = "vilicus-member-list, vilicus-private-destinations, vilicus-audit-sink, vilicus-audit-log, vilicus-additions, vilicus-alerts, vilicus-profile, vilicus-devices";
    const page = this.renderRoot.querySelector(pages2);
    await page?.updateComplete;
    (page ?? this).renderRoot.querySelector("h1")?.focus();
  }
  /**
   * What the page of the address is for who is there: that of the instance admin once the setup is done, and that of a
   * member. It is none for the other of the two, and for anybody else what the home page says, until it says who they are.
   */
  get shown() {
    if (this.page === "devices") {
      return this.isAdmin ? "not_found" : this.isOfMember ? this.page : "home";
    }
    if (this.page === "profile") {
      return this.isSignedIn ? "profile" : "home";
    }
    if (this.page === "alerts") {
      return this.isAdmin || this.isOfMember ? "alerts" : "home";
    }
    const isOfAdmin = Object.hasOwn(ADMIN_PAGES, this.page);
    const isOfMember = this.page === "additions" || this.page === "audit_log" && !this.isAdmin;
    if (isOfAdmin && this.isOfMember || isOfMember && this.isAdmin) {
      return "not_found";
    }
    return isOfAdmin && !this.isAdmin || isOfMember && !this.isOfMember ? "home" : this.page;
  }
  /** Whether it is the instance admin who is there, with the setup done. */
  get isAdmin() {
    const { offer } = this.instance;
    return offer === "finished" || offer === "administers" || offer === "destination_again" || offer === "change_destination" || offer === "replace_code";
  }
  /**
   * Whether the pages of a member are there, of whom an adult has to see that the clock of the server is in doubt. Those
   * of an enrollment are not: nobody is a member there who could confirm anything, and its session asks for nothing else.
   * Whoever finished it sees the notice on the next page.
   */
  get isSignedIn() {
    return this.isOfInstance && (this.isAdmin || this.isOfMember);
  }
  /**
   * Whether the page says how many alerts there are: on every one of somebody who is signed in, also on the one that is
   * not there, which knows of them what is unlocked.
   */
  get hasAlerts() {
    return this.isSignedIn || this.page === "not_found" && this.isOfMember;
  }
  /** Whose session it is. The administrator is no member. */
  get account() {
    return this.instance.own ?? "administrator";
  }
  /** Whether the page knows of a member what is unlocked. */
  get isOfMember() {
    const { offer } = this.instance;
    return offer === "unlock" || offer === "unlocked";
  }
  get titleKey() {
    switch (this.shown) {
      case "home":
        return this.instance.title;
      case "admin_recovery":
        return "recovery.title";
      case "enroll_from_host":
        return "enroll_host.title";
      case "pair":
        return "pair.title";
      case "reenroll":
        return "reenroll.title";
      case "check":
        return "check.title";
      case "profile":
        return "profile.title";
      case "not_found":
        return "page.not_found";
      case "additions":
        return "additions.title";
      case "alerts":
        return "alerts.list.title";
      case "audit_log":
        return "audit.title";
      case "devices":
        return "devices.title";
      default:
        return ADMIN_PAGES[this.shown];
    }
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
  goToProfile = () => {
    history.pushState(null, "", "/profile");
    void this.arrive();
  };
  /** What the Core said of the session as the language changed. Whoever chose it stays at their choice. */
  hasTold = async (answer) => {
    this.signings += 1;
    await this.present(sessionView({ kind: "answered", answer }));
  };
  updated() {
    const { offer } = this.instance;
    const isFollowing = this.isOfInstance ? FOLLOWING.includes(offer) : this.page === "not_found" && this.isOfMember;
    followChanges(this.isConnected && isFollowing);
    document.title = this.isSilent ? text("name") : text("page.title", { page: text(this.titleKey) });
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
        ${this.hasAlerts ? b2`<vilicus-alert-count .account=${this.account} .follow=${this.follow}></vilicus-alert-count>` : A}
      </header>
      ${this.windowEnd === void 0 ? A : b2`<vilicus-unlocked
            .windowEnd=${this.windowEnd}
            .isLockedHere=${this.isLockedHere}
            @locked=${this.hasLocked}
            @over=${this.timeIsOver}
          ></vilicus-unlocked>`}
      <main>
        ${this.isSignedIn ? b2`<vilicus-kill-switch-notice
                .isAdmin=${this.isAdmin}
                .whenTold=${this.hearStopped}
              ></vilicus-kill-switch-notice>
              <vilicus-clock-notice .isAdmin=${this.isAdmin}></vilicus-clock-notice>` : A}
        ${this.isOfMember && (this.isOfInstance || this.page === "not_found") && this.shown !== "additions" ? b2`<vilicus-additions-notice .member=${this.instance.own} @click=${this.follow}></vilicus-additions-notice>` : A}
        ${this.isSignedIn && this.shown !== "profile" ? b2`<vilicus-account-notice
              .notices=${this.instance.notices ?? []}
              .isAdmin=${this.isAdmin}
              @going=${this.goToProfile}
            ></vilicus-account-notice>` : A}
        ${this.pageShown()}
      </main>
    `;
  }
  /** It says nothing of the instance, which is asked nothing before somebody brings a token. */
  recovery() {
    return b2`
      <h1 tabindex="-1">${text("recovery.title")}</h1>
      <p>${text("recovery.explanation")}</p>
      <vilicus-admin-recovery @made=${this.administratorIsBack}></vilicus-admin-recovery>
    `;
  }
  /** Nor does this one, for the same reason. */
  enrollingFromHost() {
    return b2`
      <h1 tabindex="-1">${text("enroll_host.title")}</h1>
      <p>${text("enroll_host.explanation")}</p>
      <vilicus-enroll-from-host @made=${this.startAgain}></vilicus-enroll-from-host>
    `;
  }
  /** Nor this one: whether a pairing is under way is not said either. */
  pairing() {
    return b2`
      <h1 tabindex="-1">${text("pair.title")}</h1>
      <p>${text("pair.explanation")}</p>
      <vilicus-pair @made=${this.startAgain}></vilicus-pair>
    `;
  }
  /** Nor this one. */
  comingBack() {
    return b2`
      <h1 tabindex="-1">${text("reenroll.title")}</h1>
      <p>${text("reenroll.explanation")}</p>
      <vilicus-reenroll @made=${this.startAgain}></vilicus-reenroll>
    `;
  }
  /** It asks nothing before the operator uses their passkey, and says nothing of whether the command runs. */
  checking() {
    return b2`
      <h1 tabindex="-1">${text("check.title")}</h1>
      <p>${text("check.explanation")}</p>
      <vilicus-passkey-check></vilicus-passkey-check>
    `;
  }
  pageShown() {
    switch (this.shown) {
      case "home":
        return this.home();
      case "admin_recovery":
        return this.recovery();
      case "enroll_from_host":
        return this.enrollingFromHost();
      case "pair":
        return this.pairing();
      case "reenroll":
        return this.comingBack();
      case "check":
        return this.checking();
      case "not_found":
        return this.notFound();
      case "profile":
        return b2`
          <vilicus-profile
            .member=${this.instance.member}
            .own=${this.instance.own}
            .whenTold=${this.hasTold}
            .follow=${this.follow}
            @changed=${this.timeIsOver}
            @unproven=${this.passkeyIsDue}
            @exhausted=${this.triesAreUsed}
            @over=${this.timeIsOver}
          ></vilicus-profile>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "members":
        return b2`
          <vilicus-member-list></vilicus-member-list>
          ${this.stopping()}
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "private_destinations":
        return b2`
          <vilicus-private-destinations></vilicus-private-destinations>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "alerts":
        return b2`
          <vilicus-alerts .account=${this.account} .isAdmin=${this.isAdmin} .follow=${this.follow}></vilicus-alerts>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "audit_sink":
        return b2`
          <vilicus-audit-sink></vilicus-audit-sink>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "additions":
        return b2`
          <vilicus-additions .member=${this.instance.own}></vilicus-additions>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
      case "audit_log":
        return this.auditLog();
      case "devices":
        return b2`
          <vilicus-devices @removed=${this.startAgain} @unproven=${this.passkeyIsDue} @over=${this.timeIsOver}></vilicus-devices>
          <p>${this.linkTo("/", "not_found.home")}</p>
        `;
    }
  }
  /** What a member did is locked with their data, and leaves the page with it. */
  auditLog() {
    return b2`
      ${this.instance.offer === "unlock" ? b2`<h1 tabindex="-1">${text("audit.title")}</h1><p>${text("audit.locked")}</p>` : b2`<vilicus-audit-log .member=${this.instance.own}></vilicus-audit-log>`}
      <p>${this.linkTo("/", "not_found.home")}</p>
    `;
  }
  linkTo(path, words) {
    return b2`<a href=${path} @click=${this.follow}>${text(words)}</a>`;
  }
  home() {
    if (this.isSilent) {
      return b2`<div role="status"></div>`;
    }
    const { title, explanation, again, offer, proofMinutes, number, advice, unlockedUntil, overAt } = this.instance;
    return b2`
      <div role="status">
        <h1 tabindex="-1">${text(title)}</h1>
        <p>${text(explanation)}</p>
        ${number === void 0 ? A : b2`<p class="number">${text("setup.number.words", { number })}</p>`}
        ${unlockedUntil === void 0 ? A : b2`<p>${text("member.unlocked.until", { until: unlockedUntil })}</p>`}
        ${advice === void 0 ? A : b2`<p>${text(advice)}</p>`}
        ${this.instance.warning === void 0 ? A : b2`<p>${text(this.instance.warning)}</p>`}
        ${proofMinutes === void 0 ? A : b2`<p class="quiet">${proofMinutes % 60 === 0 ? text("session.proof_every.hours", { hours: proofMinutes / 60 }) : text("session.proof_every", { minutes: proofMinutes })}</p>`}
        ${this.isSigning || this.isTrying || again === "by_itself" ? this.following() : A}
      </div>
      ${offer !== void 0 && STOPPING.includes(offer) ? this.stopping() : A}
      ${overAt === void 0 ? A : b2`<vilicus-time-left .overAt=${overAt} @over=${this.timeIsOver}></vilicus-time-left>`}
      ${offer ? this.offered(offer) : A}
      ${again === "never" || again === "when_seen" ? A : b2`<button type="button" @click=${this.tryAgain}>
            ${text("action.again")}
          </button>`}
    `;
  }
  stopping() {
    return b2`<vilicus-stop-everything
      .told=${this.isSignedIn ? this.told : void 0}
      @locked=${this.hasStopped}
    ></vilicus-stop-everything>`;
  }
  linksOfAdmin() {
    return b2`
      <ul>
        <li>${this.linkTo("/profile", "profile.title")}</li>
        <li>${this.linkTo("/members", ADMIN_PAGES.members)}</li>
        <li>${this.linkTo("/private-destinations", ADMIN_PAGES.private_destinations)}</li>
        <li>${this.linkTo("/audit-sink", ADMIN_PAGES.audit_sink)}</li>
        <li>${this.linkTo("/audit-log", "audit.title")}</li>
      </ul>
    `;
  }
  offered(offer) {
    const { chosen, host } = this.instance;
    switch (offer) {
      case "setup_code":
        return b2`<vilicus-setup-code @opened=${this.setupWentOn}></vilicus-setup-code>`;
      case "setup_name":
        return b2`<vilicus-setup-name @chosen=${this.setupWentOn}></vilicus-setup-name>`;
      case "setup_check":
        return b2`<vilicus-setup-check
          .chosen=${chosen}
          @renaming=${this.renameSetup}
          @named=${this.setupMoved}
        ></vilicus-setup-check>`;
      case "setup_moved":
        return this.moved(host ?? "");
      case "setup_admin":
        return b2`<vilicus-setup-admin @made=${this.administratorIsMade}></vilicus-setup-admin>`;
      case "setup_made":
        return this.made();
      case "setup_server":
        return this.atServer();
      case "setup_secret":
        return b2`<vilicus-setup-secret @kept=${this.tryAgain}></vilicus-setup-secret>`;
      case "enroll":
        return b2`
          <vilicus-enroll @made=${this.tryAgain}></vilicus-enroll>
          <button type="button" class="other" @click=${this.tryAgain}>${text("enroll.not_now")}</button>
        `;
      case "enroll_passphrase":
        return b2`<vilicus-enroll-passphrase @kept=${this.tryAgain}></vilicus-enroll-passphrase>${this.leave()}`;
      case "enroll_secret":
        return b2`
          <vilicus-setup-secret .member=${this.instance.member?.name} @kept=${this.tryAgain}></vilicus-setup-secret>
          ${this.leave()}
        `;
      case "enroll_destination":
        return b2`
          <vilicus-setup-destination
            .isEnrolling=${true}
            .offered=${this.instance.server}
            @kept=${this.tryAgain}
          ></vilicus-setup-destination>
          ${this.leave()}
        `;
      case "sign_in":
        return this.signingIn();
      case "setup_destination":
        return b2`
          <vilicus-setup-destination @kept=${this.tryAgain}></vilicus-setup-destination>
          <button type="button" class="other" @click=${this.signOut}>${text("action.sign_out")}</button>
        `;
      case "destination_again":
        return b2`
          <vilicus-setup-destination .isAgain=${true} @kept=${this.tryAgain}></vilicus-setup-destination>
          <h2>${text("setup.destination_again.else")}</h2>
          ${this.linksOfAdmin()}
          <button type="button" class="other" @click=${this.replaceCode}>${text("replace.open")}</button>
          <button type="button" class="other" @click=${this.signOut}>${text("action.sign_out")}</button>
        `;
      case "change_destination":
        return b2`
          <vilicus-setup-destination @kept=${this.tryAgain}></vilicus-setup-destination>
          <button type="button" class="other" @click=${this.tryAgain}>${text("alerts.keep")}</button>
        `;
      case "replace_code":
        return b2`
          <vilicus-replace-code @kept=${this.tryAgain}></vilicus-replace-code>
          <button type="button" class="other" @click=${this.tryAgain}>${text("replace.keep")}</button>
        `;
      case "finished":
        return b2`
          <button type="button" @click=${this.enroll}>${text("enroll.start")}</button>
          ${this.administering()}
        `;
      case "administers":
        return this.administering();
      case "unlock":
        return b2`${this.unlocking(false)}<p>${this.linkTo("/profile", "profile.title")}</p>${this.leavingSession()}`;
      case "unlocked":
        return b2`
          ${this.isChanging ? b2`<h2 tabindex="-1">${text("unlock.another")}</h2>${this.unlocking(true)}` : A}
          <button type="button" class=${this.isChanging ? "other" : ""} @click=${this.changeEnd}>
            ${this.isChanging ? text("unlock.keep") : text("unlock.another")}
          </button>
          <p>${this.linkTo("/profile", "profile.title")}</p>
          <p>${this.linkTo("/audit-log", "audit.title")}</p>
          <p class="quiet leaving">${text("unlock.sign_out")}</p>
          ${this.leavingSession()}
        `;
      default:
        return b2`<button type="button" @click=${this.runOffer}>${text(OFFERS[offer])}</button>`;
    }
  }
  /** The page is that of a member. Whoever set the instance up in this browser finds its administration beside it. */
  signingIn() {
    const [first, other] = this.owners;
    if (first === void 0 || other === void 0) {
      return b2`${this.isUnsettled ? b2`<p>${text("sign_in.unsettled_alone")}</p>` : ""}<button type="button" @click=${this.signInFirst}>${text("action.sign_in")}</button>`;
    }
    return b2`
      ${first === "administrator" ? b2`<p>${text("sign_in.unsettled")}</p>` : b2`<p class="quiet">${text("sign_in.two")}</p>`}
      <button type="button" @click=${this.signInFirst}>${text(SIGN_IN[first])}</button>
      <button type="button" class="other" @click=${this.signInOther}>${text(SIGN_IN[other])}</button>
    `;
  }
  unlocking(isUnlocked) {
    return b2`<vilicus-unlock
      .proposed=${this.instance.member?.window_minutes}
      .isUnlocked=${isUnlocked}
      .isOvertaken=${this.isOvertaken}
      .whenUnlocked=${this.hasUnlocked}
      @unproven=${this.passkeyIsDue}
      @exhausted=${this.triesAreUsed}
      @overtaken=${this.wasOvertaken}
    ></vilicus-unlock>`;
  }
  leavingSession() {
    return b2`
      <p>${this.linkTo("/additions", "additions.title")}</p>
      <button type="button" class="other" @click=${this.signOut}>${text("action.sign_out")}</button>
    `;
  }
  /** What the administrator can do besides. */
  administering() {
    return b2`
      ${this.linksOfAdmin()}
      <p>${text("alerts.lost_phone")}</p>
      <button type="button" class="other" @click=${this.changeDestination}>${text("alerts.change")}</button>
      <button type="button" class="other" @click=${this.replaceCode}>${text("replace.open")}</button>
      <button type="button" class="other" @click=${this.signOut}>${text("action.sign_out")}</button>
    `;
  }
  /** The end of an enrollment that is not finished. */
  leave() {
    return b2`
      <p class="quiet leaving">${text("enroll.leave.explanation")}</p>
      <button type="button" class="other" @click=${this.signOut}>${text("enroll.leave")}</button>
    `;
  }
  /** Where the setup goes on, and what is needed there. */
  moved(host) {
    return b2`
      <ol>
        <li>${text("setup.moved.code")} <code>${text("setup.command.token")}</code></li>
        <li>${text("setup.moved.open")} <a href=${`https://${host}/`}>${text("setup.address", { host })}</a></li>
      </ol>
      <p>${text("setup.moved.devices")}</p>
      <p class="quiet">${text("setup.moved.lost")} <code>${text("setup.command.restart")}</code></p>
    `;
  }
  /** What the operator does on the host before anything else, and here. */
  made() {
    return b2`
      <ol>
        <li>${text("setup.step.command")} <code>${text("setup.command.finish")}</code></li>
        <li>${text("setup.made.sign_in")}</li>
      </ol>
    `;
  }
  /** The step that is done at the server, while this page waits. */
  atServer() {
    return b2`
      ${this.instance.number === void 0 ? b2`<p>${text("setup.step.command")} <code>${text("setup.command.finish")}</code></p>` : b2`<p>${text("setup.number.not_asked")}</p>`}
      <button type="button" class="other" @click=${this.signOut}>${text("action.sign_out")}</button>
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
      <p>${this.linkTo("/", "not_found.home")}</p>
    `;
  }
};
customElements.define("vilicus-shell", Shell);

// src/workers.ts
async function endWorkers() {
  try {
    for (const left of await navigator.serviceWorker.getRegistrations()) {
      await left.unregister();
    }
  } catch {
  }
}

// src/main.ts
void endWorkers();
