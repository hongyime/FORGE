import fs from "node:fs";
import path from "node:path";

const D = {
  en: {
    hint: "Runs your local CLI with its own login -- FORGE stores no credentials.",
    p: {
      claudeCli: ["Claude Code", "Runs the locally installed Claude Code CLI; uses its own login, stores no API key"],
      geminiCli: ["Gemini CLI", "Runs the locally installed Gemini CLI; uses its own login, stores no API key"],
      opencodeCli: ["opencode", "Runs the locally installed opencode CLI; uses its own login, stores no API key"],
      piCli: ["Pi", "Runs the locally installed Pi CLI; uses its own login, stores no API key"],
      agyCli: ["Antigravity", "Runs the locally installed Antigravity (agy) CLI; uses its own login, stores no API key"],
      copilotCli: ["Copilot CLI", "Runs the locally installed GitHub Copilot CLI; uses its own login, stores no API key"],
    },
  },
  zh: {
    hint: "\u4f7f\u7528\u672c\u673a CLI \u53ca\u5176\u81ea\u5e26\u767b\u5f55\u6001\u8fd0\u884c,FORGE \u4e0d\u5b58\u50a8\u4efb\u4f55\u51ed\u8bc1.",
    p: {
      claudeCli: ["Claude Code", "\u8fd0\u884c\u672c\u673a\u5df2\u5b89\u88c5\u7684 Claude Code CLI;\u4f7f\u7528\u5176\u81ea\u5e26\u767b\u5f55\u6001,\u4e0d\u5b58\u50a8 API \u5bc6\u94a5"],
      geminiCli: ["Gemini CLI", "\u8fd0\u884c\u672c\u673a\u5df2\u5b89\u88c5\u7684 Gemini CLI;\u4f7f\u7528\u5176\u81ea\u5e26\u767b\u5f55\u6001,\u4e0d\u5b58\u50a8 API \u5bc6\u94a5"],
      opencodeCli: ["opencode", "\u8fd0\u884c\u672c\u673a\u5df2\u5b89\u88c5\u7684 opencode CLI;\u4f7f\u7528\u5176\u81ea\u5e26\u767b\u5f55\u6001,\u4e0d\u5b58\u50a8 API \u5bc6\u94a5"],
      piCli: ["Pi", "\u8fd0\u884c\u672c\u673a\u5df2\u5b89\u88c5\u7684 Pi CLI;\u4f7f\u7528\u5176\u81ea\u5e26\u767b\u5f55\u6001,\u4e0d\u5b58\u50a8 API \u5bc6\u94a5"],
      agyCli: ["Antigravity", "\u8fd0\u884c\u672c\u673a\u5df2\u5b89\u88c5\u7684 Antigravity (agy) CLI;\u4f7f\u7528\u5176\u81ea\u5e26\u767b\u5f55\u6001,\u4e0d\u5b58\u50a8 API \u5bc6\u94a5"],
      copilotCli: ["Copilot CLI", "\u8fd0\u884c\u672c\u673a\u5df2\u5b89\u88c5\u7684 GitHub Copilot CLI;\u4f7f\u7528\u5176\u81ea\u5e26\u767b\u5f55\u6001,\u4e0d\u5b58\u50a8 API \u5bc6\u94a5"],
    },
  },
  ko: {
    hint: "\ub85c\uceec CLI\ub97c \uc790\uccb4 \ub85c\uadf8\uc778\uc73c\ub85c \uc2e4\ud589\ud569\ub2c8\ub2e4. FORGE\ub294 \uc790\uaca9 \uc99d\uba85\uc744 \uc800\uc7a5\ud558\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4.",
    p: {
      claudeCli: ["Claude Code", "\ub85c\uceec\uc5d0 \uc124\uce58\ub41c Claude Code CLI\ub97c \uc2e4\ud589\ud569\ub2c8\ub2e4. \uc790\uccb4 \ub85c\uadf8\uc778\uc744 \uc0ac\uc6a9\ud558\uba70 API \ud0a4\ub97c \uc800\uc7a5\ud558\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4"],
      geminiCli: ["Gemini CLI", "\ub85c\uceec\uc5d0 \uc124\uce58\ub41c Gemini CLI\ub97c \uc2e4\ud589\ud569\ub2c8\ub2e4. \uc790\uccb4 \ub85c\uadf8\uc778\uc744 \uc0ac\uc6a9\ud558\uba70 API \ud0a4\ub97c \uc800\uc7a5\ud558\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4"],
      opencodeCli: ["opencode", "\ub85c\uceec\uc5d0 \uc124\uce58\ub41c opencode CLI\ub97c \uc2e4\ud589\ud569\ub2c8\ub2e4. \uc790\uccb4 \ub85c\uadf8\uc778\uc744 \uc0ac\uc6a9\ud558\uba70 API \ud0a4\ub97c \uc800\uc7a5\ud558\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4"],
      piCli: ["Pi", "\ub85c\uceec\uc5d0 \uc124\uce58\ub41c Pi CLI\ub97c \uc2e4\ud589\ud569\ub2c8\ub2e4. \uc790\uccb4 \ub85c\uadf8\uc778\uc744 \uc0ac\uc6a9\ud558\uba70 API \ud0a4\ub97c \uc800\uc7a5\ud558\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4"],
      agyCli: ["Antigravity", "\ub85c\uceec\uc5d0 \uc124\uce58\ub41c Antigravity(agy) CLI\ub97c \uc2e4\ud589\ud569\ub2c8\ub2e4. \uc790\uccb4 \ub85c\uadf8\uc778\uc744 \uc0ac\uc6a9\ud558\uba70 API \ud0a4\ub97c \uc800\uc7a5\ud558\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4"],
      copilotCli: ["Copilot CLI", "\ub85c\uceec\uc5d0 \uc124\uce58\ub41c GitHub Copilot CLI\ub97c \uc2e4\ud589\ud569\ub2c8\ub2e4. \uc790\uccb4 \ub85c\uadf8\uc778\uc744 \uc0ac\uc6a9\ud558\uba70 API \ud0a4\ub97c \uc800\uc7a5\ud558\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4"],
    },
  },
  ja: {
    hint: "\u30ed\u30fc\u30ab\u30eb CLI \u3092\u72ec\u81ea\u306e\u30ed\u30b0\u30a4\u30f3\u3067\u5b9f\u884c\u3057\u307e\u3059.FORGE \u306f\u8a8d\u8a3c\u60c5\u5831\u3092\u4fdd\u5b58\u3057\u307e\u305b\u3093.",
    p: {
      claudeCli: ["Claude Code", "\u30ed\u30fc\u30ab\u30eb\u306b\u30a4\u30f3\u30b9\u30c8\u30fc\u30eb\u3055\u308c\u305f Claude Code CLI \u3092\u5b9f\u884c\u3057\u307e\u3059.\u72ec\u81ea\u306e\u30ed\u30b0\u30a4\u30f3\u3092\u4f7f\u7528\u3057,API \u30ad\u30fc\u306f\u4fdd\u5b58\u3057\u307e\u305b\u3093"],
      geminiCli: ["Gemini CLI", "\u30ed\u30fc\u30ab\u30eb\u306b\u30a4\u30f3\u30b9\u30c8\u30fc\u30eb\u3055\u308c\u305f Gemini CLI \u3092\u5b9f\u884c\u3057\u307e\u3059.\u72ec\u81ea\u306e\u30ed\u30b0\u30a4\u30f3\u3092\u4f7f\u7528\u3057,API \u30ad\u30fc\u306f\u4fdd\u5b58\u3057\u307e\u305b\u3093"],
      opencodeCli: ["opencode", "\u30ed\u30fc\u30ab\u30eb\u306b\u30a4\u30f3\u30b9\u30c8\u30fc\u30eb\u3055\u308c\u305f opencode CLI \u3092\u5b9f\u884c\u3057\u307e\u3059.\u72ec\u81ea\u306e\u30ed\u30b0\u30a4\u30f3\u3092\u4f7f\u7528\u3057,API \u30ad\u30fc\u306f\u4fdd\u5b58\u3057\u307e\u305b\u3093"],
      piCli: ["Pi", "\u30ed\u30fc\u30ab\u30eb\u306b\u30a4\u30f3\u30b9\u30c8\u30fc\u30eb\u3055\u308c\u305f Pi CLI \u3092\u5b9f\u884c\u3057\u307e\u3059.\u72ec\u81ea\u306e\u30ed\u30b0\u30a4\u30f3\u3092\u4f7f\u7528\u3057,API \u30ad\u30fc\u306f\u4fdd\u5b58\u3057\u307e\u305b\u3093"],
      agyCli: ["Antigravity", "\u30ed\u30fc\u30ab\u30eb\u306b\u30a4\u30f3\u30b9\u30c8\u30fc\u30eb\u3055\u308c\u305f Antigravity (agy) CLI \u3092\u5b9f\u884c\u3057\u307e\u3059.\u72ec\u81ea\u306e\u30ed\u30b0\u30a4\u30f3\u3092\u4f7f\u7528\u3057,API \u30ad\u30fc\u306f\u4fdd\u5b58\u3057\u307e\u305b\u3093"],
      copilotCli: ["Copilot CLI", "\u30ed\u30fc\u30ab\u30eb\u306b\u30a4\u30f3\u30b9\u30c8\u30fc\u30eb\u3055\u308c\u305f GitHub Copilot CLI \u3092\u5b9f\u884c\u3057\u307e\u3059.\u72ec\u81ea\u306e\u30ed\u30b0\u30a4\u30f3\u3092\u4f7f\u7528\u3057,API \u30ad\u30fc\u306f\u4fdd\u5b58\u3057\u307e\u305b\u3093"],
    },
  },
  es: {
    hint: "Ejecuta el CLI local con su propio inicio de sesi\u00f3n; FORGE no almacena credenciales.",
    p: {
      claudeCli: ["Claude Code", "Ejecuta el CLI Claude Code instalado localmente; usa su propio inicio de sesi\u00f3n y no almacena ninguna clave de API"],
      geminiCli: ["Gemini CLI", "Ejecuta el CLI Gemini instalado localmente; usa su propio inicio de sesi\u00f3n y no almacena ninguna clave de API"],
      opencodeCli: ["opencode", "Ejecuta el CLI opencode instalado localmente; usa su propio inicio de sesi\u00f3n y no almacena ninguna clave de API"],
      piCli: ["Pi", "Ejecuta el CLI Pi instalado localmente; usa su propio inicio de sesi\u00f3n y no almacena ninguna clave de API"],
      agyCli: ["Antigravity", "Ejecuta el CLI Antigravity (agy) instalado localmente; usa su propio inicio de sesi\u00f3n y no almacena ninguna clave de API"],
      copilotCli: ["Copilot CLI", "Ejecuta el CLI GitHub Copilot instalado localmente; usa su propio inicio de sesi\u00f3n y no almacena ninguna clave de API"],
    },
  },
};

let failed = false;
for (const [lang, cfg] of Object.entries(D)) {
  const file = path.join("messages", lang + ".json");
  let src = fs.readFileSync(file, "utf8");
  const before = src;

  const blocks = Object.entries(cfg.p)
    .map(
      ([k, [name, desc]]) =>
        `,\n        "${k}": {\n          "name": ${JSON.stringify(name)},\n          "desc": ${JSON.stringify(desc)}\n        }`,
    )
    .join("");
  src = src.replace(/("codexCli":\s*\{[^}]*\})/, "$1" + blocks);
  src = src.replace(/("cli":\s*\{\s*"hint":\s*")[^"]*(")/, (_, a, b) => a + cfg.hint + b);

  try {
    JSON.parse(src);
  } catch (e) {
    console.error(lang + ": invalid JSON after edit: " + e.message);
    failed = true;
    continue;
  }
  if (src === before) {
    console.error(lang + ": no replacement happened");
    failed = true;
    continue;
  }
  fs.writeFileSync(file, src);
  console.log(lang + ": ok");
}
process.exit(failed ? 1 : 0);
