#!/usr/bin/env node
// Proves every configured lint rule rejects its sample file: the custom rules
// by running them, and Biome's noRestrictedGlobals / noDangerouslySetInnerHtml
// by running Biome on the linttest/biome samples. Mirrors scripts/check-lint-rules.sh.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { lintFile, lintTree, RULES } from "./lint-rules.mjs";

const webDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const sampleRoot = path.join(webDir, "linttest", "src");

// Every custom rule must have at least one sample that it rejects.
const CUSTOM_SAMPLES = [
  {
    rule: "feature-boundaries",
    file: "features/instance/imports-other-feature.ts",
  },
  {
    rule: "feature-boundaries",
    file: "features/instance/imports-root-absolute.ts",
  },
  {
    rule: "feature-boundaries",
    file: "features/instance/imports-alias.ts",
  },
  {
    rule: "feature-boundaries",
    file: "features/instance/dynamic-import-nonliteral.ts",
  },
  {
    rule: "local-storage-helper",
    file: "features/instance/local-storage.ts",
  },
  {
    rule: "local-storage-helper",
    file: "features/instance/local-storage-bracket.ts",
  },
  {
    rule: "local-storage-helper",
    file: "features/instance/test/helper.ts",
  },
  {
    rule: "no-dangerously-set-inner-html",
    file: "features/instance/dangerously-set-inner-html.tsx",
  },
  {
    rule: "no-dangerously-set-inner-html",
    file: "features/instance/dangerously-spread.tsx",
  },
  {
    rule: "no-dangerously-set-inner-html",
    file: "features/instance/dangerously-create-element.ts",
  },
  {
    rule: "no-raw-fetch",
    file: "features/instance/raw-fetch.ts",
  },
  {
    rule: "no-raw-fetch",
    file: "features/instance/fetch-assigned.ts",
  },
  {
    rule: "no-raw-fetch",
    file: "features/instance/fetch-bracket.ts",
  },
  {
    rule: "no-raw-fetch",
    file: "features/instance/fetch-call.ts",
  },
  {
    rule: "no-raw-fetch",
    file: "features/instance/generated/nested.ts",
  },
];

// Biome enforces the direct cases of the storage, fetch and inner-HTML rules.
const BIOME_SAMPLES = [
  {
    rule: "lint/style/noRestrictedGlobals",
    file: "linttest/biome/direct-local-storage.ts",
  },
  {
    rule: "lint/style/noRestrictedGlobals",
    file: "linttest/biome/direct-fetch.ts",
  },
  {
    rule: "lint/security/noDangerouslySetInnerHtml",
    file: "linttest/biome/direct-dangerously-set-inner-html.tsx",
  },
];

function sorted(values) {
  return [...values].sort();
}

let failed = false;

// The configured custom rule list and the sampled list must match exactly.
const sampledRules = sorted(new Set(CUSTOM_SAMPLES.map((sample) => sample.rule)));
const configuredRules = sorted(new Set(RULES));
if (JSON.stringify(configuredRules) !== JSON.stringify(sampledRules)) {
  console.error("configured custom lint rules do not match the sampled rules:");
  console.error(`configured: ${configuredRules.join(", ")}`);
  console.error(`sampled:    ${sampledRules.join(", ")}`);
  process.exit(1);
}

// The sample config must keep the same linter rules as the project config, so
// the samples prove the rules the project actually runs.
function canonical(value) {
  if (Array.isArray(value)) {
    return value.map(canonical);
  }
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [key, canonical(value[key])]),
    );
  }
  return value;
}
const rootBiomeConfig = JSON.parse(fs.readFileSync(path.join(webDir, "biome.json"), "utf8"));
const sampleBiomeConfig = JSON.parse(
  fs.readFileSync(path.join(webDir, "linttest", "biome.json"), "utf8"),
);
if (
  JSON.stringify(canonical(rootBiomeConfig.linter)) !==
  JSON.stringify(canonical(sampleBiomeConfig.linter))
) {
  console.error("linttest/biome.json linter rules do not match biome.json");
  failed = true;
}

// Every custom sample is rejected by its named rule, both alone and in the tree.
const diagnostics = lintTree(sampleRoot);
for (const sample of CUSTOM_SAMPLES) {
  const samplePath = path.join(sampleRoot, sample.file);
  const single = lintFile(sampleRoot, samplePath);
  if (!single.some((diagnostic) => diagnostic.rule === sample.rule)) {
    console.error(`sample ${sample.file} was not rejected by ${sample.rule}`);
    failed = true;
    continue;
  }
  if (
    !diagnostics.some(
      (diagnostic) => diagnostic.file === sample.file && diagnostic.rule === sample.rule,
    )
  ) {
    console.error(`tree lint did not report ${sample.rule} on ${sample.file}`);
    failed = true;
    continue;
  }
  console.log(`ok: ${sample.rule} rejects linttest/src/${sample.file}`);
}

// Any diagnostic from a rule that is not in the sampled set (including a parse
// error) means a sample or a rule is not covered.
const unexplained = diagnostics.filter((diagnostic) => !sampledRules.includes(diagnostic.rule));
for (const diagnostic of unexplained) {
  console.error(
    `unexplained diagnostic: ${diagnostic.file}: ${diagnostic.rule}: ${diagnostic.message}`,
  );
  failed = true;
}

// Biome must reject each direct-case sample with the named rule.
const biomeBin = path.join(webDir, "node_modules", "@biomejs", "biome", "bin", "biome");
const biomeConfig = path.join(webDir, "linttest", "biome.json");
const biomeRun = spawnSync(
  process.execPath,
  [
    biomeBin,
    "lint",
    "--config-path",
    biomeConfig,
    "--reporter=json",
    path.join(webDir, "linttest", "biome"),
  ],
  { encoding: "utf8" },
);
if (biomeRun.error) {
  console.error(`could not run Biome on the samples: ${biomeRun.error.message}`);
  process.exit(1);
}
let biomeReport;
try {
  biomeReport = JSON.parse(biomeRun.stdout);
} catch {
  console.error(`Biome sample output was not JSON:\n${biomeRun.stdout}\n${biomeRun.stderr}`);
  process.exit(1);
}
const biomeDiagnostics = biomeReport.diagnostics ?? [];
const diagnosticPath = (diagnostic) => {
  const locationPath = diagnostic.location?.path;
  const raw = typeof locationPath === "string" ? locationPath : (locationPath?.file ?? "");
  return String(raw).split(path.sep).join("/");
};
for (const sample of BIOME_SAMPLES) {
  const expectedSuffix = sample.file.replace(/^linttest\//, "");
  const matched = biomeDiagnostics.some(
    (diagnostic) =>
      diagnostic.category === sample.rule && diagnosticPath(diagnostic).endsWith(expectedSuffix),
  );
  if (!matched) {
    console.error(`Biome did not reject ${sample.file} with ${sample.rule}`);
    failed = true;
    continue;
  }
  console.log(`ok: Biome ${sample.rule} rejects ${sample.file}`);
}
// Every diagnostic Biome reports on the sample directory must be one of the
// sampled rules, otherwise the sample set and the config have drifted.
for (const diagnostic of biomeDiagnostics) {
  if (!BIOME_SAMPLES.some((sample) => sample.rule === diagnostic.category)) {
    console.error(
      `unexplained Biome diagnostic: ${diagnosticPath(diagnostic) || "?"}: ${diagnostic.category}: ${diagnostic.description ?? ""}`,
    );
    failed = true;
  }
}

if (failed) {
  process.exit(1);
}
console.log("all lint rules reject their samples");
