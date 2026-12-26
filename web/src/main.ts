// Lit's module is the first to run, so that the one Trusted Types policy the page may have, `lit-html`, is
// Lit's own (D122). What is imported below it runs after it.
import "lit";
import "./shell.ts";
import { endWorkers } from "./workers.ts";

void endWorkers();
