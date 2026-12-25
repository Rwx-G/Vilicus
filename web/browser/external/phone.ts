/**
 * The page of the test on a phone (Story 7.5, AC4): it shows one record after another, as `page.ts` does, and says what
 * is to be done with each. What reached anybody is judged by the server, which gives the steps (`phone.mjs`).
 */
import "../../src/external-content.ts";
import { beSignedIn } from "./signed.ts";

interface Step {
  readonly record: string;
  readonly say: string;
}

async function ask<Answer>(path: string, method: string): Promise<Answer> {
  const answer = await fetch(path, { method });
  return (await answer.json()) as Answer;
}

await beSignedIn();
const steps = await ask<Step[]>("/phone/begin", "POST");
const told = document.createElement("p");
const next = document.createElement("button");
const holder = document.createElement("div");
next.textContent = "Next";
document.body.replaceChildren(told, next, holder);

for (const [index, { record, say }] of steps.entries()) {
  told.textContent = `${index + 1} of ${steps.length}. ${say}`;
  const element = document.createElement("vilicus-external-content");
  Object.assign(element, { record });
  holder.replaceChildren(element);
  await new Promise((resolve) => next.addEventListener("click", resolve, { once: true }));
}
holder.replaceChildren();
next.remove();
told.textContent = "Waiting for what is on its way...";
const wrong = await ask<string[]>("/phone/end", "POST");
told.textContent = wrong.length === 0 ? "PASS" : `FAIL: ${wrong.join("; ")}`;
