import { resolveLocale } from "@/i18n/config";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

// Browser tab title and search-engine description. layout.tsx renders these as
// static metadata for every page. This is a build-time value, so it does not
// react to anything at runtime.
const META_BY_LOCALE: Record<"en", { title: string; description: string }> = {
  en: {
    title: "FORGE -- Autonomous Penetration Testing Console",
    description: "An LLM-driven system console for autonomous penetration testing",
  },
};

export const APP_CONFIG = {
  name: "FORGE",
  version: packageJson.version,
  copyright: `(c) ${currentYear}, FORGE.`,
  meta: META_BY_LOCALE[resolveLocale()],
};
