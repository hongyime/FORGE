/**
 * Script: check-i18n-keys.ts
 *
 * Compares the shipped English catalog (messages/en.json) against the keys
 * actually used by `t("...")` calls in src/. Fails when code uses a key the
 * catalog lacks. Catalog keys with no static call are reported, not failed:
 * keys may be assembled dynamically (e.g. `t(\`status.${state}\`)`).
 *
 * Run: npm run check:i18n
 */

import { extractMessageKeys, flattenKeys } from "./i18n-keys";
import fs from "node:fs";
import path from "node:path";

const SRC_DIR = path.resolve(__dirname, "..");
const BASELINE_FILE = path.resolve(__dirname, "../../messages/en.json");

function preview(keys: string[]): string {
  const shown = keys.slice(0, 20).join(", ");
  return keys.length > 20 ? `${shown} ...` : shown;
}

const baseline = flattenKeys(JSON.parse(fs.readFileSync(BASELINE_FILE, "utf8")) as unknown);
const { keys: used, dynamic } = extractMessageKeys(SRC_DIR);

const missing = [...used].filter((key) => !baseline.has(key)).sort();
const unused = [...baseline].filter((key) => !used.has(key)).sort();

console.log("-".repeat(64));
console.log(`i18n key check (baseline: en.json, ${baseline.size} keys)`);
console.log(`used in src: ${used.size} keys, ${dynamic.length} dynamic (skipped)`);
console.log("-".repeat(64));

if (missing.length) {
  console.error(`[FAIL] ${missing.length} used key(s) missing from en.json: ${preview(missing)}`);
} else {
  console.log(`[OK] every statically used key exists in en.json`);
}
if (unused.length) {
  console.log(`[INFO] ${unused.length} catalog key(s) have no static call: ${preview(unused)}`);
}

console.log("-".repeat(64));
if (used.size === 0) {
  console.error("No translation keys extracted; the extractor is broken.");
  process.exit(1);
}
if (missing.length) {
  console.error("i18n keys drifted. Add the missing keys to messages/en.json and rerun.");
  process.exit(1);
}
console.log("i18n keys match.");
