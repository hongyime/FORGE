import { getRequestConfig } from "next-intl/server";

import { type Locale, resolveLocale } from "./config";

// English is the only shipped message catalog. The explicit import map keeps the
// bundler from pulling the whole messages/ directory in as a context module.
const loaders: Record<Locale, () => Promise<{ default: Record<string, unknown> }>> = {
  en: () => import("../../messages/en.json"),
};

// next-intl request configuration. This build has no locale-segment routing or
// middleware, so the locale is fixed to English here.
export default getRequestConfig(async () => {
  const locale = resolveLocale();
  const messages = (await loaders[locale]()).default;
  return { locale, messages };
});
