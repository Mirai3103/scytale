// Custom lint rules for the web source tree. Biome handles formatting and
// standard rules; these four rules encode Scytale-specific boundaries and
// security constraints that Biome cannot express.
import fs from "node:fs";
import path from "node:path";
import { parseSync } from "oxc-parser";

/** The complete set of custom rules. check-lint-rules.mjs asserts this matches the sampled set. */
export const RULES = [
  "feature-boundaries",
  "local-storage-helper",
  "no-dangerously-set-inner-html",
  "no-raw-fetch",
];

const SOURCE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx"]);
const STORAGE_HELPER = "lib/storage.ts";

function toPosix(filePath) {
  return filePath.split(path.sep).join("/");
}

function listSourceFiles(rootDir) {
  const files = [];
  function visit(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "node_modules" || entry.name === "generated") {
          continue;
        }
        visit(full);
      } else if (SOURCE_EXTENSIONS.has(path.extname(entry.name))) {
        files.push(full);
      }
    }
  }
  visit(rootDir);
  return files.sort();
}

function isTestFile(relativePath) {
  return (
    /\.test\.[tj]sx?$/.test(relativePath) ||
    relativePath.startsWith("test/") ||
    relativePath.includes("/test/")
  );
}

function featureOf(relativePath) {
  const match = /^features\/([^/]+)\//.exec(relativePath);
  return match ? match[1] : undefined;
}

function literalString(node) {
  return node && node.type === "Literal" && typeof node.value === "string" ? node.value : undefined;
}

function walk(node, visit) {
  if (!node || typeof node !== "object") {
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) {
      walk(item, visit);
    }
    return;
  }
  if (typeof node.type === "string") {
    visit(node);
  }
  for (const key of Object.keys(node)) {
    if (key === "parent") {
      continue;
    }
    walk(node[key], visit);
  }
}

function checkFeatureBoundary(relativePath, specifier) {
  const feature = featureOf(relativePath);
  if (!feature || !specifier.startsWith(".")) {
    return undefined;
  }
  const resolved = path.posix.normalize(
    path.posix.join(path.posix.dirname(relativePath), specifier),
  );
  const target = /(?:^|\/)features\/([^/]+)(?:\/|$)/.exec(resolved);
  if (target && target[1] !== feature) {
    return `imports ${specifier}, which crosses from feature ${feature} into feature ${target[1]}`;
  }
  return undefined;
}

function importSources(program) {
  const specifiers = [];
  walk(program, (node) => {
    if (
      (node.type === "ImportDeclaration" ||
        node.type === "ExportNamedDeclaration" ||
        node.type === "ExportAllDeclaration") &&
      node.source
    ) {
      const value = literalString(node.source);
      if (value !== undefined) {
        specifiers.push(value);
      }
    } else if (node.type === "ImportExpression") {
      const value = literalString(node.source);
      if (value !== undefined) {
        specifiers.push(value);
      }
    }
  });
  return specifiers;
}

/** Lint one parsed source file. Returns diagnostics for every rule that rejects it. */
export function lintFile(rootDir, filePath) {
  const relativePath = toPosix(path.relative(rootDir, filePath));
  if (isTestFile(relativePath)) {
    return [];
  }
  const source = fs.readFileSync(filePath, "utf8");
  const parsed = parseSync(filePath, source);
  if (parsed.errors.length > 0) {
    return [
      {
        rule: "parse-error",
        file: relativePath,
        message: parsed.errors[0].message ?? "syntax error",
      },
    ];
  }
  const diagnostics = [];
  const report = (rule, message) => diagnostics.push({ rule, file: relativePath, message });

  for (const specifier of importSources(parsed.program)) {
    const boundary = checkFeatureBoundary(relativePath, specifier);
    if (boundary) {
      report("feature-boundaries", boundary);
    }
  }

  walk(parsed.program, (node) => {
    if (node.type === "JSXAttribute" && node.name?.type === "JSXIdentifier") {
      if (node.name.name === "dangerouslySetInnerHTML") {
        report("no-dangerously-set-inner-html", "dangerouslySetInnerHTML is not allowed");
      }
    }
    if (node.type === "Identifier" && node.name === "localStorage") {
      if (relativePath !== STORAGE_HELPER) {
        report("local-storage-helper", `localStorage is only allowed in ${STORAGE_HELPER}`);
      }
    }
    if (node.type === "CallExpression") {
      const callee = node.callee;
      const isFetch =
        (callee?.type === "Identifier" && callee.name === "fetch") ||
        (callee?.type === "MemberExpression" &&
          !callee.computed &&
          callee.property?.type === "Identifier" &&
          callee.property.name === "fetch");
      if (isFetch) {
        report("no-raw-fetch", "use the generated API client instead of fetch");
      }
    }
  });

  return diagnostics;
}

/** Lint every production source file under rootDir. */
export function lintTree(rootDir) {
  const diagnostics = [];
  for (const filePath of listSourceFiles(rootDir)) {
    diagnostics.push(...lintFile(rootDir, filePath));
  }
  return diagnostics;
}
