// Supported display locales. FORGE ships an English-only console: there is no
// locale routing, language switcher or non-English message catalog.
export const LOCALES = ["en"] as const;
export type Locale = (typeof LOCALES)[number];

export const DEFAULT_LOCALE: Locale = "en";

// Native name for the (singleton) display-language label.
export const LOCALE_LABELS: Record<Locale, string> = {
  en: "English",
};

// Storage keys kept for callers that still write a preference. The value is
// always "en", so nothing reads a non-English locale back.
export const LOCALE_COOKIE = "forge_locale";
export const LOCALE_STORAGE_KEY = "forge_locale";

// Narrows an arbitrary string to a supported locale.
export function isLocale(raw: unknown): raw is Locale {
  return typeof raw === "string" && (LOCALES as readonly string[]).includes(raw);
}

// Resolves the active locale. The console is English-only, so this always
// returns "en" regardless of NEXT_PUBLIC_LOCALE or a stale stored preference.
export function resolveLocale(): Locale {
  return DEFAULT_LOCALE;
}
