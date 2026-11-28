/**
 * i18n key helpers.
 *
 * `extractMessageKeys` statically reads every `t("...")` call in `src/` and pairs
 * it with the namespace of its `useTranslations`/`getTranslations` binding.
 * `flattenKeys` + `diffKeys` compare that usage against the shipped catalog, so
 * the CLI checker and the Vitest guard share one definition of "missing".
 */

import * as ts from "typescript";

import fs from "node:fs";
import path from "node:path";

export interface KeyDiff {
  missing: string[]; // used in code, absent from the catalog
  extra: string[]; // in the catalog, not found statically (may be built dynamically)
}

/** Flattens a nested JSON object into "a.b.c" keys. Arrays and primitives are leaves. */
export function flattenKeys(tree: unknown, prefix = ""): Set<string> {
  const out = new Set<string>();
  if (tree === null || typeof tree !== "object" || Array.isArray(tree)) {
    if (prefix) out.add(prefix);
    return out;
  }
  for (const [key, value] of Object.entries(tree as Record<string, unknown>)) {
    const path = prefix ? `${prefix}.${key}` : key;
    for (const leaf of flattenKeys(value, path)) out.add(leaf);
  }
  return out;
}

/** Returns baseline-relative missing and extra keys, sorted. */
export function diffKeys(baseline: Set<string>, target: Set<string>): KeyDiff {
  const missing = [...baseline].filter((k) => !target.has(k)).sort();
  const extra = [...target].filter((k) => !baseline.has(k)).sort();
  return { missing, extra };
}

/** True when neither side has a key the other lacks. */
export function isInSync(diff: KeyDiff): boolean {
  return diff.missing.length === 0 && diff.extra.length === 0;
}

const SKIP_DIRS = new Set(["node_modules", ".next", "scripts"]);
const TRANSLATOR_CALLS = new Set(["useTranslations", "getTranslations"]);

/** Recursively collects `.ts`/`.tsx` files under `dir`, skipping tooling and build output. */
export function collectSourceFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      collectSourceFiles(path.join(dir, entry.name), out);
    } else if (/\.(ts|tsx)$/.test(entry.name)) {
      out.push(path.join(dir, entry.name));
    }
  }
  return out;
}

/** Namespace of a `useTranslations("ns")` / `getTranslations("ns")` initializer, if any. */
function translatorNamespace(init: ts.Expression): string | null {
  const expr = ts.isAwaitExpression(init) ? init.expression : init;
  if (!ts.isCallExpression(expr) || !ts.isIdentifier(expr.expression)) return null;
  if (!TRANSLATOR_CALLS.has(expr.expression.text)) return null;
  const first = expr.arguments[0];
  return first && ts.isStringLiteralLike(first) ? first.text : "";
}

/** Finds the translator namespace bound to `name` in the nearest enclosing function scope. */
function namespaceForCall(call: ts.Node, name: string): string | null {
  for (let node: ts.Node | undefined = call; node; node = node.parent) {
    if (!ts.isFunctionLike(node)) continue;
    let found: string | null = null;
    const scan = (current: ts.Node): void => {
      if (current !== node && ts.isFunctionLike(current)) return; // nested scope owns its own bindings
      if (
        ts.isVariableDeclaration(current) &&
        ts.isIdentifier(current.name) &&
        current.name.text === name &&
        current.initializer
      ) {
        const ns = translatorNamespace(current.initializer);
        if (ns !== null) found = ns;
      }
      ts.forEachChild(current, scan);
    };
    scan(node);
    if (found !== null) return found;
  }
  return null;
}

export interface ExtractedKeys {
  keys: Set<string>;
  /** t(...) calls whose first argument is not a literal, e.g. template-built keys. */
  dynamic: string[];
}

/**
 * Statically extracts every translation key used in `srcDir`.
 * Han-only strings are not candidates: only `t("...")` calls on a translator
 * binding count.
 */
export function extractMessageKeys(srcDir: string): ExtractedKeys {
  const keys = new Set<string>();
  const dynamic: string[] = [];

  for (const file of collectSourceFiles(srcDir).sort()) {
    const source = fs.readFileSync(file, "utf8");
    if (!/useTranslations|getTranslations/.test(source)) continue;

    const scriptKind = file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
    const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, scriptKind);

    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
        const namespace = namespaceForCall(node, node.expression.text);
        if (namespace !== null) {
          const first = node.arguments[0];
          if (first && ts.isStringLiteralLike(first)) {
            keys.add(namespace ? `${namespace}.${first.text}` : first.text);
          } else if (first) {
            const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
            dynamic.push(`${path.relative(srcDir, file)}:${line}`);
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }

  return { keys, dynamic };
}
