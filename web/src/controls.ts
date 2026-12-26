import { css } from "lit";

/** What a title, a text and a button look like, in every component. */
export const controls = css`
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
