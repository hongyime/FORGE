import { describe, expect, it } from "vitest";

import { DEFAULT_LOCALE, isLocale, LOCALE_LABELS, LOCALES, resolveLocale } from "./config";

describe("i18n config", () => {
  it("ships English as the only locale", () => {
    expect([...LOCALES]).toEqual(["en"]);
    expect(Object.keys(LOCALE_LABELS)).toEqual(["en"]);
    expect(LOCALE_LABELS.en).toBe("English");
  });

  it("isLocale narrows known locale strings only", () => {
    expect(isLocale("en")).toBe(true);
    expect(isLocale("ko")).toBe(false);
    expect(isLocale("es")).toBe(false);
    expect(isLocale("ja")).toBe(false);
    expect(isLocale("fr")).toBe(false);
    expect(isLocale("")).toBe(false);
    expect(isLocale(null)).toBe(false);
    expect(isLocale(undefined)).toBe(false);
    expect(isLocale(1)).toBe(false);
  });

  it("resolveLocale always returns English regardless of NEXT_PUBLIC_LOCALE", () => {
    const original = process.env.NEXT_PUBLIC_LOCALE;
    try {
      process.env.NEXT_PUBLIC_LOCALE = "ko";
      expect(resolveLocale()).toBe(DEFAULT_LOCALE);

      process.env.NEXT_PUBLIC_LOCALE = "fr";
      expect(resolveLocale()).toBe(DEFAULT_LOCALE);

      delete process.env.NEXT_PUBLIC_LOCALE;
      expect(resolveLocale()).toBe(DEFAULT_LOCALE);
    } finally {
      if (original === undefined) delete process.env.NEXT_PUBLIC_LOCALE;
      else process.env.NEXT_PUBLIC_LOCALE = original;
    }
  });
});
