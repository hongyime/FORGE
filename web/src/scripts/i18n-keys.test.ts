import { describe, expect, it } from "vitest";

import {
  diffKeys,
  extractMessageKeys,
  flattenKeys,
  isInSync,
} from "./i18n-keys";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

describe("i18n key guard", () => {
  it("extracts t() keys by scope and ignores Han-only literals", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "forge-i18n-"));
    try {
      fs.writeFileSync(
        path.join(dir, "scoped.tsx"),
        [
          'function A() { const t = useTranslations("ns.a"); return t("x"); }',
          'function B() { const t = useTranslations("ns.b"); return t("y"); }',
          'export const raw = "\\u4eea\\u8868\\u76d8";',
        ].join("\n"),
      );
      fs.writeFileSync(
        path.join(dir, "han.tsx"),
        "export const raw = <span>\\u4eea\\u8868\\u76d8</span>;",
      );

      const { keys } = extractMessageKeys(dir);
      expect([...keys].sort()).toEqual(["ns.a.x", "ns.b.y"]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("detects missing and extra keys with the same helper the CLI uses", () => {
    const baseline = new Set(["a", "a.b", "a.c"]);
    const target = new Set(["a", "a.b", "a.d"]);
    const diff = diffKeys(baseline, target);
    expect(diff.missing).toEqual(["a.c"]);
    expect(diff.extra).toEqual(["a.d"]);
    expect(isInSync(diff)).toBe(false);
  });

  it("flattens nested trees and keeps array and primitive leaves", () => {
    expect(flattenKeys({ a: { b: "x" }, c: ["y"] })).toEqual(
      new Set(["a.b", "c"]),
    );
  });
});
