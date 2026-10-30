import { describe, expect, it } from "vitest";

import {
  buildGuidePayload,
  CLI_ADAPTERS,
  defaultGuideName,
  type GuideForm,
  resolveFormat,
  validateForm,
} from "./provider-guide-state";

const anthropicForm: GuideForm = {
  provider: "anthropic",
  name: "",
  apiKey: "sk-a",
  baseUrl: "",
  proxy: "",
  model: "claude-opus-4-8",
};

describe("resolveFormat / defaultGuideName", () => {
  it.each([
    ["anthropic", "anthropic", "Anthropic"],
    ["openai", "openai", "OpenAI"],
    ["openai-responses", "openai-responses", "OpenAI"],
    ["custom", "openai", ""],
    ["cli-codex", "", "Codex CLI"],
  ] as const)("%s", (p, format, name) => {
    expect(resolveFormat(p)).toBe(format);
    expect(defaultGuideName(p)).toBe(name);
  });
});

describe("CLI_ADAPTERS", () => {
  it("lists every backend adapter, including kiro-cli", () => {
    expect(CLI_ADAPTERS.map((c) => c.adapter)).toContain("kiro-cli");
  });
});

describe("validateForm", () => {
  it("passes a complete anthropic preset even with empty name (auto-named)", () => {
    expect(validateForm(anthropicForm)).toBeNull();
  });

  it("requires a model first", () => {
    expect(validateForm({ ...anthropicForm, model: " " })).toBe("modelRequired");
  });

  it("requires base_url only for the custom provider", () => {
    expect(validateForm({ ...anthropicForm, provider: "custom" })).toBe("baseUrlRequired");
    expect(
      validateForm({ ...anthropicForm, provider: "custom", baseUrl: " https://relay/v1 ", name: "Relay" }),
    ).toBeNull();
  });

  it("requires a manual name for the custom provider", () => {
    expect(validateForm({ ...anthropicForm, provider: "custom", baseUrl: "https://relay/v1" })).toBe("nameRequired");
  });

  it("keeps the CLI provider keyless: only the model is demanded", () => {
    expect(validateForm({ ...anthropicForm, provider: "cli-codex", apiKey: "", baseUrl: "" })).toBeNull();
    expect(validateForm({ ...anthropicForm, provider: "cli-codex", model: " " })).toBe("modelRequired");
  });
});

describe("buildGuidePayload", () => {
  it("builds the minimal always-streaming profile payload with the preset default name", () => {
    expect(buildGuidePayload(anthropicForm)).toEqual({
      name: "Anthropic",
      format: "anthropic",
      model: "claude-opus-4-8",
      base_url: "",
      proxy: "",
      api_key: "sk-a",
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
      retry: {
        connect: { attempts: 0, interval_ms: 0 },
        empty: { attempts: 0, interval_ms: 0 },
        stream: { attempts: 0, interval_ms: 0 },
      },
    });
  });

  it("keeps a trimmed custom base_url and openai format", () => {
    const p = buildGuidePayload({
      ...anthropicForm,
      provider: "custom",
      name: " Relay ",
      baseUrl: " https://relay/v1 ",
    });
    expect(p.base_url).toBe("https://relay/v1");
    expect(p.format).toBe("openai");
    expect(p.name).toBe("Relay");
  });

  it("builds the keyless CLI profile: kind=cli, credentials never enter FORGE storage", () => {
    expect(buildGuidePayload({ ...anthropicForm, provider: "cli-codex", model: " gpt-5-codex ", name: "" })).toEqual({
      name: "Codex CLI",
      format: "",
      model: "gpt-5-codex",
      base_url: "",
      proxy: "",
      api_key: "",
      kind: "cli",
      cli_adapter: "codex",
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
      retry: {
        connect: { attempts: 0, interval_ms: 0 },
        empty: { attempts: 0, interval_ms: 0 },
        stream: { attempts: 0, interval_ms: 0 },
      },
    });
  });
});
