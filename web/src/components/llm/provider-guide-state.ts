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

export const CLI_ADAPTERS: {
  provider: GuideProvider;
  adapter: string;
  name: string;
}[] = [
  { provider: "cli-codex", adapter: "codex", name: "Codex CLI" },
  { provider: "cli-claude", adapter: "claude", name: "Claude Code" },
  { provider: "cli-gemini", adapter: "gemini", name: "Gemini CLI" },
  { provider: "cli-opencode", adapter: "opencode", name: "opencode" },
  { provider: "cli-pi", adapter: "pi", name: "Pi" },
  { provider: "cli-agy", adapter: "agy", name: "Antigravity" },
  { provider: "cli-copilot", adapter: "copilot", name: "Copilot CLI" },
  { provider: "cli-kiro", adapter: "kiro-cli", name: "Kiro CLI" },
];

export function cliAdapterOf(p: GuideProvider): string | null {
  return CLI_ADAPTERS.find((c) => c.provider === p)?.adapter ?? null;
}

export function isCliProvider(p: GuideProvider): boolean {
  return cliAdapterOf(p) !== null;
}

export function resolveFormat(
  p: GuideProvider,
): "anthropic" | "openai" | "openai-responses" | "" {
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

export interface GuideForm {
  provider: GuideProvider;
  name: string;
  apiKey: string;
  baseUrl: string;
  proxy: string;
  model: string;
}

export type GuideFormError =
  "nameRequired" | "modelRequired" | "baseUrlRequired";

export function validateForm(f: GuideForm): GuideFormError | null {
  if (!f.model.trim()) return "modelRequired";
  if (f.provider === "custom" && !f.baseUrl.trim()) return "baseUrlRequired";
  if (!f.name.trim() && !defaultGuideName(f.provider)) return "nameRequired";
  return null;
}

const ZERO_RETRY = {
  connect: { attempts: 0, interval_ms: 0 },
  empty: { attempts: 0, interval_ms: 0 },
  stream: { attempts: 0, interval_ms: 0 },
};

export function buildGuidePayload(f: GuideForm) {
  const adapter = cliAdapterOf(f.provider);
  if (adapter) {
    return {
      name: (f.name.trim() || defaultGuideName(f.provider)).trim(),
      format: "",
      model: f.model.trim(),
      base_url: "",
      proxy: "",
      api_key: "",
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
