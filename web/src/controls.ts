import { css } from "lit";

/** What a title, a text and a button look like, in every component. */
export const controls = css`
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
