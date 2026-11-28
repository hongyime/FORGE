/**
 * Script: extract-i18n.ts
 *
 * Lists the translation keys the console actually uses: every `t("...")` call
 * paired with its `useTranslations`/`getTranslations` namespace. Han-only
 * strings are not scanned; untranslated literals must be converted to `t()`
 * calls before they appear here.
 *
 * Run: npm run extract:i18n [-- --json]
 */

import { extractMessageKeys } from "./i18n-keys";
import path from "node:path";

const SRC_DIR = path.resolve(__dirname, "..");

const { keys, dynamic } = extractMessageKeys(SRC_DIR);
const sorted = [...keys].sort();

if (process.argv.includes("--json")) {
  console.log(JSON.stringify(sorted, null, 2));
} else {
  console.log("-".repeat(64));
  console.log(`i18n key extraction (${sorted.length} keys)`);
  console.log("-".repeat(64));
  for (const key of sorted) console.log(key);
  console.log("-".repeat(64));
  console.log(`${dynamic.length} dynamic call(s) skipped (non-literal key argument)`);
  for (const site of dynamic) console.log(`  ${site}`);
}
