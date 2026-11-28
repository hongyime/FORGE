// LLM 引导向导的纯逻辑层:接入预设,表单校验,保存载荷构造.
// 不依赖 React 与 API 客户端,便于单测;组件层(provider-guide.tsx)只做渲染与调用.

/** 向导能选择的接入形态.custom = OpenAI 兼容自建端点(需填 base_url);
 *  cli-* = 本机 CLI 适配器(kind=cli,工作包 C):codex + 六种接口稳定的非交互 CLI. */
export type GuideProvider =
  | "anthropic"
  | "openai"
  | "openai-responses"
  | "custom"
  | "cli-codex"
  | "cli-claude"
  | "cli-gemini"
  | "cli-opencode"
  | "cli-pi"
  | "cli-agy"
  | "cli-copilot"
  | "cli-kiro";

/** CLI 适配器清单:provider id 后缀即 cli_adapter,name 为预设配置名.
 *  与 agent/cli 的适配器注册表,schema.sql 的 CHECK 三处必须一致. */
export const CLI_ADAPTERS: { provider: GuideProvider; adapter: string; name: string }[] = [
  { provider: "cli-codex", adapter: "codex", name: "Codex CLI" },
  { provider: "cli-claude", adapter: "claude", name: "Claude Code" },
  { provider: "cli-gemini", adapter: "gemini", name: "Gemini CLI" },
  { provider: "cli-opencode", adapter: "opencode", name: "opencode" },
  { provider: "cli-pi", adapter: "pi", name: "Pi" },
  { provider: "cli-agy", adapter: "agy", name: "Antigravity" },
  { provider: "cli-copilot", adapter: "copilot", name: "Copilot CLI" },
  { provider: "cli-kiro", adapter: "kiro-cli", name: "Kiro CLI" },
];

/** CLI 适配器 id;非 CLI 形态返回 null. */
export function cliAdapterOf(p: GuideProvider): string | null {
  return CLI_ADAPTERS.find((c) => c.provider === p)?.adapter ?? null;
}

export function isCliProvider(p: GuideProvider): boolean {
  return cliAdapterOf(p) !== null;
}

/** 各接入形态对应的 profile format.custom 固定走 openai(Chat Completions);
 * CLI 档案发空串:运行时语义由 kind 决定,format 仅满足 DB CHECK(服务端归一). */
export function resolveFormat(p: GuideProvider): "anthropic" | "openai" | "openai-responses" | "" {
  if (isCliProvider(p)) return "";
  switch (p) {
    case "openai-responses":
      return "openai-responses";
    case "anthropic":
      return "anthropic";
    default:
      return "openai";
  }
}

/** 预设接入形态的默认配置名;custom 必须自己起名(返回空). */
export function defaultGuideName(p: GuideProvider): string {
  const cli = CLI_ADAPTERS.find((c) => c.provider === p);
  if (cli) return cli.name;
  switch (p) {
    case "anthropic":
      return "Anthropic";
    case "openai":
      return "OpenAI";
    case "openai-responses":
      return "OpenAI";
    default:
      return "";
  }
}

/** 引导表单形态(组件层把受控状态收敛后传入). */
export interface GuideForm {
  provider: GuideProvider;
  name: string;
  apiKey: string;
  baseUrl: string; // 仅 provider==="custom" 有意义
  proxy: string;
  model: string;
}

/** 校验错误码(与 i18n key 后缀一致);null = 可以继续. */
export type GuideFormError = "nameRequired" | "modelRequired" | "baseUrlRequired";

/** 校验顺序固定:model -> baseUrl(仅 custom)-> name. */
export function validateForm(f: GuideForm): GuideFormError | null {
  if (!f.model.trim()) return "modelRequired";
  if (f.provider === "custom" && !f.baseUrl.trim()) return "baseUrlRequired";
  if (!f.name.trim() && !defaultGuideName(f.provider)) return "nameRequired";
  return null;
}

/** 全零重试覆盖 = 跟随全局策略;(与 ProfileSheet 的 ZERO_OVERRIDE 同义,此处内联避免组件间耦合). */
const ZERO_RETRY = {
  connect: { attempts: 0, interval_ms: 0 },
  empty: { attempts: 0, interval_ms: 0 },
  stream: { attempts: 0, interval_ms: 0 },
};

/**
 * 构造 POST /llm/profiles 的载荷.向导只产出「最小可用」配置:
 *   streaming=true(与 ProfileSheet 的默认一致),思考参数为空(不发送),
 *   限速/优先级/输出上限为 0(跟服务端默认),重试全零(跟随全局策略).
 * 其余高级项(限速,思考开关,session 头等)引导用户改用系统页的完整编辑表单.
 */
export function buildGuidePayload(f: GuideForm) {
  const adapter = cliAdapterOf(f.provider);
  if (adapter) {
    return {
      name: (f.name.trim() || defaultGuideName(f.provider)).trim(),
      format: "",
      model: f.model.trim(),
      base_url: "", // CLI 档案(设计 section 2.1):服务端校验 base_url/api_key 必须为空
      proxy: "",
      api_key: "", // 凭证留在本机 CLI 账户(审计 section 9),FORGE 存储内绝不落 key
      kind: "cli",
      cli_adapter: adapter,
      rate_per_second: 0,
      rate_per_minute: 0,
      context_window_k: 0,
      thinking_type: "",
      reasoning_effort: "",
      priority: 0,
      pool_exclude: false,
      streaming: true,
      max_tokens: 0,
      max_tokens_field: "",
      session_header_key: "",
      retry: ZERO_RETRY,
    };
  }
  const format = resolveFormat(f.provider);
  return {
    name: (f.name.trim() || defaultGuideName(f.provider)).trim(),
    format,
    model: f.model.trim(),
    base_url: f.provider === "custom" ? f.baseUrl.trim() : "",
    proxy: f.proxy.trim(),
    api_key: f.apiKey,
    rate_per_second: 0,
    rate_per_minute: 0,
    context_window_k: 0,
    thinking_type: "",
    reasoning_effort: "",
    priority: 0,
    pool_exclude: false,
    streaming: true,
    max_tokens: 0,
    max_tokens_field: "",
    session_header_key: "",
    retry: ZERO_RETRY,
  };
}
