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
    hint: "使用本机 CLI 及其自带登录态运行,FORGE 不存储任何凭证.",
    p: {
      claudeCli: ["Claude Code", "运行本机已安装的 Claude Code CLI;使用其自带登录态,不存储 API 密钥"],
      geminiCli: ["Gemini CLI", "运行本机已安装的 Gemini CLI;使用其自带登录态,不存储 API 密钥"],
      opencodeCli: ["opencode", "运行本机已安装的 opencode CLI;使用其自带登录态,不存储 API 密钥"],
      piCli: ["Pi", "运行本机已安装的 Pi CLI;使用其自带登录态,不存储 API 密钥"],
      agyCli: ["Antigravity", "运行本机已安装的 Antigravity (agy) CLI;使用其自带登录态,不存储 API 密钥"],
      copilotCli: ["Copilot CLI", "运行本机已安装的 GitHub Copilot CLI;使用其自带登录态,不存储 API 密钥"],
    },
  },
  ko: {
    hint: "로컬 CLI를 자체 로그인으로 실행합니다. FORGE는 자격 증명을 저장하지 않습니다.",
    p: {
      claudeCli: ["Claude Code", "로컬에 설치된 Claude Code CLI를 실행합니다. 자체 로그인을 사용하며 API 키를 저장하지 않습니다"],
      geminiCli: ["Gemini CLI", "로컬에 설치된 Gemini CLI를 실행합니다. 자체 로그인을 사용하며 API 키를 저장하지 않습니다"],
      opencodeCli: ["opencode", "로컬에 설치된 opencode CLI를 실행합니다. 자체 로그인을 사용하며 API 키를 저장하지 않습니다"],
      piCli: ["Pi", "로컬에 설치된 Pi CLI를 실행합니다. 자체 로그인을 사용하며 API 키를 저장하지 않습니다"],
      agyCli: ["Antigravity", "로컬에 설치된 Antigravity(agy) CLI를 실행합니다. 자체 로그인을 사용하며 API 키를 저장하지 않습니다"],
      copilotCli: ["Copilot CLI", "로컬에 설치된 GitHub Copilot CLI를 실행합니다. 자체 로그인을 사용하며 API 키를 저장하지 않습니다"],
    },
  },
  ja: {
    hint: "ローカル CLI を独自のログインで実行します.FORGE は認証情報を保存しません.",
    p: {
      claudeCli: ["Claude Code", "ローカルにインストールされた Claude Code CLI を実行します.独自のログインを使用し,API キーは保存しません"],
      geminiCli: ["Gemini CLI", "ローカルにインストールされた Gemini CLI を実行します.独自のログインを使用し,API キーは保存しません"],
      opencodeCli: ["opencode", "ローカルにインストールされた opencode CLI を実行します.独自のログインを使用し,API キーは保存しません"],
      piCli: ["Pi", "ローカルにインストールされた Pi CLI を実行します.独自のログインを使用し,API キーは保存しません"],
      agyCli: ["Antigravity", "ローカルにインストールされた Antigravity (agy) CLI を実行します.独自のログインを使用し,API キーは保存しません"],
      copilotCli: ["Copilot CLI", "ローカルにインストールされた GitHub Copilot CLI を実行します.独自のログインを使用し,API キーは保存しません"],
    },
  },
  es: {
    hint: "Ejecuta el CLI local con su propio inicio de sesión; FORGE no almacena credenciales.",
    p: {
      claudeCli: ["Claude Code", "Ejecuta el CLI Claude Code instalado localmente; usa su propio inicio de sesión y no almacena ninguna clave de API"],
      geminiCli: ["Gemini CLI", "Ejecuta el CLI Gemini instalado localmente; usa su propio inicio de sesión y no almacena ninguna clave de API"],
      opencodeCli: ["opencode", "Ejecuta el CLI opencode instalado localmente; usa su propio inicio de sesión y no almacena ninguna clave de API"],
      piCli: ["Pi", "Ejecuta el CLI Pi instalado localmente; usa su propio inicio de sesión y no almacena ninguna clave de API"],
      agyCli: ["Antigravity", "Ejecuta el CLI Antigravity (agy) instalado localmente; usa su propio inicio de sesión y no almacena ninguna clave de API"],
      copilotCli: ["Copilot CLI", "Ejecuta el CLI GitHub Copilot instalado localmente; usa su propio inicio de sesión y no almacena ninguna clave de API"],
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
