// Custom lint rules for the web source tree. Biome enforces the direct cases
// (noRestrictedGlobals for fetch and localStorage, noDangerouslySetInnerHtml);
// these rules cover the bypasses Biome does not see and the feature boundaries
// Biome cannot express.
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

// Names that must never be referenced anywhere in production source. Matching
// identifiers, string literals and static templates catches member access
// through brackets, object keys, createElement configs, aliases and calls.
const FORBIDDEN_NAMES = new Map([
  ["fetch", "no-raw-fetch"],
  ["localStorage", "local-storage-helper"],
  ["dangerouslySetInnerHTML", "no-dangerously-set-inner-html"],
]);

function toPosix(filePath) {
  return filePath.split(path.sep).join("/");
}

function listSourceFiles(rootDir) {
  const files = [];
  function visit(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "node_modules") {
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

// Only the generated API client and the top-level test support directory are
// exempt. A production file in a nested test/ or generated/ directory is linted.
function isExempt(relativePath) {
  return relativePath.startsWith("api/generated/") || relativePath.startsWith("test/");
}

function featureOf(relativePath) {
  const match = /^features\/([^/]+)\//.exec(relativePath);
  return match ? match[1] : undefined;
}

function staticString(node) {
  if (!node) {
    return undefined;
  }
  if (node.type === "Literal" && typeof node.value === "string") {
    return node.value;
  }
  if (
    node.type === "TemplateLiteral" &&
    node.expressions.length === 0 &&
    node.quasis.length === 1
  ) {
    return node.quasis[0].value.cooked ?? node.quasis[0].value.raw;
  }
  return undefined;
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

// Map a module specifier to a path relative to src/. Relative, "/src/..." and
// the "@/..." alias all resolve here; bare package specifiers return undefined.
function resolveSpecifier(relativePath, specifier) {
  if (specifier.startsWith(".")) {
    return path.posix.normalize(path.posix.join(path.posix.dirname(relativePath), specifier));
  }
  if (specifier.startsWith("/src/")) {
    return path.posix.normalize(specifier.slice("/src/".length));
  }
  if (specifier.startsWith("@/")) {
    return path.posix.normalize(specifier.slice(2));
  }
  return undefined;
}

function checkFeatureBoundary(relativePath, specifier) {
  const feature = featureOf(relativePath);
  const resolved = resolveSpecifier(relativePath, specifier);
  if (!feature || !resolved) {
    return undefined;
  }
  const target = /^features\/([^/]+)(?:\/|$)/.exec(resolved);
  if (target && target[1] !== feature) {
    return `imports ${specifier}, which crosses from feature ${feature} into feature ${target[1]}`;
  }
  return undefined;
}

function importSpecifiers(program) {
  const staticSpecifiers = [];
  const dynamicExpressions = [];
  walk(program, (node) => {
    if (
      (node.type === "ImportDeclaration" ||
        node.type === "ExportNamedDeclaration" ||
        node.type === "ExportAllDeclaration") &&
      node.source
    ) {
      const value = staticString(node.source);
      if (value !== undefined) {
        staticSpecifiers.push(value);
      }
    } else if (node.type === "ImportExpression") {
      dynamicExpressions.push(node);
    }
  });
  return { staticSpecifiers, dynamicExpressions };
}

/** Lint one parsed source file. Returns diagnostics for every rule that rejects it. */
export function lintFile(rootDir, filePath) {
  const relativePath = toPosix(path.relative(rootDir, filePath));
  if (isExempt(relativePath)) {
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

  const { staticSpecifiers, dynamicExpressions } = importSpecifiers(parsed.program);
  for (const specifier of staticSpecifiers) {
    const boundary = checkFeatureBoundary(relativePath, specifier);
    if (boundary) {
      report("feature-boundaries", boundary);
    }
  }
  for (const expression of dynamicExpressions) {
    const specifier = staticString(expression.source);
    if (specifier === undefined) {
      report(
        "feature-boundaries",
        "dynamic import() must use a string literal so its target can be checked",
      );
      continue;
    }
    const boundary = checkFeatureBoundary(relativePath, specifier);
    if (boundary) {
      report("feature-boundaries", boundary);
    }
  }

  walk(parsed.program, (node) => {
    const name =
      node.type === "Identifier" || node.type === "JSXIdentifier"
        ? node.name
        : node.type === "Literal"
          ? typeof node.value === "string"
            ? node.value
            : undefined
          : node.type === "TemplateLiteral"
            ? staticString(node)
            : undefined;
    if (name === undefined) {
      return;
    }
    const rule = FORBIDDEN_NAMES.get(name);
    if (!rule) {
      return;
    }
    if (rule === "local-storage-helper" && relativePath === STORAGE_HELPER) {
      return;
    }
    if (rule === "no-raw-fetch") {
      report(rule, "use the generated API client instead of fetch");
    } else if (rule === "local-storage-helper") {
      report(rule, `localStorage is only allowed in ${STORAGE_HELPER}`);
    } else {
      report(rule, "dangerouslySetInnerHTML is not allowed");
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
