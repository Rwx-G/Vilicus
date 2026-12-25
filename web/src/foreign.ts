import { css, html, nothing, type TemplateResult } from "lit";

import type { Foreign } from "./api/cbor.ts";
import { Component } from "./component.ts";
import { text } from "./text.ts";

/** A part of a text that somebody else wrote, as a member sees it. */
export interface Piece {
  readonly shown: string;
  /** Whether it stands for a character that nobody would see, or that moves those around it. */
  readonly isMark: boolean;
}

/**
 * A whole emoji, some of which hold characters that are marked elsewhere, or one character that shows nothing by
 * itself, that turns the text around it, or that has no meaning anywhere. A line break shows as one.
 */
const APART =
  /(\p{RGI_Emoji})|[[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Cn}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u{2800}]--[\n]]/gv;

/** All of `value`, with a mark in the place of each character that could mislead who reads it. */
export function piecesOf(value: string): ReadonlyArray<Piece> {
  const pieces: Piece[] = [];
  let plain = "";
  let end = 0;
  for (const found of value.matchAll(APART)) {
    plain += value.slice(end, found.index);
    end = found.index + found[0].length;
    if (found[1] !== undefined) {
      plain += found[1];
      continue;
    }
    if (plain !== "") {
      pieces.push({ shown: plain, isMark: false });
      plain = "";
    }
    const code = found[0].codePointAt(0) as number;
    pieces.push({ shown: `U+${code.toString(16).toUpperCase().padStart(4, "0")}`, isMark: true });
  }
  plain += value.slice(end);
  return plain === "" ? pieces : [...pieces, { shown: plain, isMark: false }];
}

/**
 * A text that somebody else wrote, for a member who decides by it: the name of a file, a message, a name. It is in a
 * block of its own, so that it changes nothing of what is said around it, and all of it is shown, however long.
 */
class ForeignText extends Component {
  static override properties = {
    foreign: { attribute: false },
  };

  static override styles = css`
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

  declare foreign: Foreign | undefined;

  protected override render(): TemplateResult | typeof nothing {
    if (this.foreign === undefined) {
      return nothing;
    }
    const { foreign } = this.foreign;
    if (foreign === "") {
      return html`<span class="quiet">${text("text.empty")}</span>`;
    }
    return html`<bdi>${piecesOf(foreign).map(({ shown, isMark }) =>
      isMark
        ? html`<span class="mark">${text("text.foreign", { words: shown })}</span>`
        : text("text.foreign", { words: shown }),
    )}</bdi>`;
  }
}
customElements.define("vilicus-foreign-text", ForeignText);
