#!/usr/bin/env node
// Runs the custom rules over the configured source directory.
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { lintTree } from "./lint-rules.mjs";

const rootDir = path.resolve(process.argv[2] ?? "src");

const diagnostics = lintTree(rootDir);
if (diagnostics.length > 0) {
  for (const diagnostic of diagnostics) {
    console.error(`${diagnostic.file}: ${diagnostic.rule}: ${diagnostic.message}`);
  }
  console.error(`${diagnostics.length} custom lint error(s)`);
  process.exit(1);
}
console.log(
  `custom lint rules passed for ${path.relative(path.dirname(fileURLToPath(import.meta.url)), rootDir) || "."}`,
);
