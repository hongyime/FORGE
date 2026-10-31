"use client";

import type { ReactNode } from "react";

import { NextIntlClientProvider } from "next-intl";

import enMessages from "../../messages/en.json";
import type { Locale } from "./config";
import { useActiveLocale } from "./locale-store";

// The only shipped catalog. Bundling it statically keeps the provider compatible
// with the static `output: "export"` build.
const MESSAGES: Record<Locale, Record<string, unknown>> = {
  en: enMessages as Record<string, unknown>,
};

// Time zone of the runtime (browser or prerender server).
const TIME_ZONE = Intl.DateTimeFormat().resolvedOptions().timeZone;

export function IntlRuntimeProvider({ children }: Readonly<{ children: ReactNode }>) {
  const locale = useActiveLocale();

  return (
    <NextIntlClientProvider locale={locale} messages={MESSAGES[locale]} timeZone={TIME_ZONE}>
      {children}
    </NextIntlClientProvider>
  );
}
