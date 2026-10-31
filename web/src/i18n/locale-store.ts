"use client";

import { type Locale, resolveLocale } from "./config";

// The display locale is pinned to English; there is no runtime switching. The
// hook stays so components that read the active locale keep compiling and
// always resolve "en".
export function useActiveLocale(): Locale {
  return resolveLocale();
}
