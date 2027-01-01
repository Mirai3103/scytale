#!/usr/bin/env node
// Proves every configured custom lint rule rejects its sample file, and that
// the configured rule set matches the sampled set. Mirrors scripts/check-lint-rules.sh.
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { lintFile, lintTree, RULES } from "./lint-rules.mjs";

const webDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const sampleRoot = path.join(webDir, "linttest", "src");

// Every custom rule must have one sample that it rejects.
const SAMPLES = [
  {
    rule: "feature-boundaries",
    file: "features/instance/imports-other-feature.ts",
  },
  {
    rule: "local-storage-helper",
    file: "features/instance/local-storage.ts",
  },
  {
    rule: "no-dangerously-set-inner-html",
    file: "features/instance/dangerously-set-inner-html.tsx",
  },
  {
    rule: "no-raw-fetch",
    file: "features/instance/raw-fetch.ts",
  },
];

function sorted(values) {
  return [...values].sort();
}

const sampledRules = sorted(new Set(SAMPLES.map((sample) => sample.rule)));
const configuredRules = sorted(new Set(RULES));
if (JSON.stringify(configuredRules) !== JSON.stringify(sampledRules)) {
  console.error("configured custom lint rules do not match the sampled rules:");
  console.error(`configured: ${configuredRules.join(", ")}`);
  console.error(`sampled:    ${sampledRules.join(", ")}`);
  process.exit(1);
}

// Run every sample file and every other file in the sample tree.
const diagnostics = lintTree(sampleRoot);

let failed = false;
for (const sample of SAMPLES) {
  const samplePath = path.join(sampleRoot, sample.file);
  const rejected = lintFile(sampleRoot, samplePath).some((d) => d.rule === sample.rule);
  if (!rejected) {
    console.error(`sample ${sample.file} was not rejected by ${sample.rule}`);
    failed = true;
    continue;
  }
  console.log(`ok: ${sample.rule} rejects linttest/src/${sample.file}`);
}

// A diagnostic from a rule that is not in the sampled set is a configuration error.
const unexplained = diagnostics.filter(
  (diagnostic) => !SAMPLES.some((sample) => sample.rule === diagnostic.rule),
);
if (unexplained.length > 0) {
  for (const diagnostic of unexplained) {
    console.error(
      `unexplained diagnostic: ${diagnostic.file}: ${diagnostic.rule}: ${diagnostic.message}`,
    );
  }
  failed = true;
}

// Every sample must be the only thing failing: the tree check must see every sample.
for (const sample of SAMPLES) {
  if (!diagnostics.some((d) => d.file === sample.file && d.rule === sample.rule)) {
    console.error(`tree lint did not report ${sample.rule} on ${sample.file}`);
    failed = true;
  }
}

if (failed) {
  process.exit(1);
}
console.log("all custom lint rules reject their samples");
