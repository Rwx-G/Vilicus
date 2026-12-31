import { css } from "lit";

/** What the steps of the setup look like, in each of its elements. */
export const steps = css`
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
