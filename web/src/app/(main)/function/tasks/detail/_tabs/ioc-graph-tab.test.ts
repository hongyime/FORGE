import { describe, expect, it } from "vitest";

import { fmtSeen, metaOf, shortValue } from "./ioc-graph-tab";

describe("ioc graph helpers", () => {
  it("truncates hash and tls_cert values to a readable prefix", () => {
    expect(
      shortValue({ id: "hash:h", type: "hash", value: "abcdef0123456789abcdef", canonical: "abcdef0123456789abcdef" }),
    ).toBe("abcdef012345");
    expect(shortValue({ id: "tls_cert:t", type: "tls_cert", value: "9f2c1a", canonical: "9f2c1a" })).toBe("9f2c1a");
  });

  it("keeps full value for non-digest node types", () => {
    expect(shortValue({ id: "domain:d", type: "domain", value: "www.example.com", canonical: "www.example.com" })).toBe(
      "www.example.com",
    );
  });

  it("falls back to the canonical value when value is empty", () => {
    expect(shortValue({ id: "ip:i", type: "ip", value: "", canonical: "203.0.113.9" })).toBe("203.0.113.9");
  });

  it("formats seen timestamps as UTC without millis", () => {
    expect(fmtSeen("2026-10-27T03:00:00Z")).toBe("2026-10-27 03:00:00Z");
    expect(fmtSeen("2026-10-27T03:00:00.123Z")).toBe("2026-10-27 03:00:00Z");
  });

  it("renders a dash for a missing seen timestamp", () => {
    expect(fmtSeen()).toBe("-");
    expect(fmtSeen("")).toBe("-");
  });

  it("passes through non-parseable seen values", () => {
    expect(fmtSeen("not-a-date")).toBe("not-a-date");
  });

  it("has a colour and icon for every declared entity kind", () => {
    for (const kind of [
      "task",
      "domain",
      "ip",
      "url",
      "hash",
      "tls_cert",
      "asn",
      "org",
      "registrar",
      "email",
      "account",
      "app",
    ]) {
      const meta = metaOf(kind);
      expect(meta.hex).toMatch(/^#[0-9a-f]{6}$/);
      expect(meta.size).toBeGreaterThan(0);
      expect(typeof meta.icon).toBe("object");
    }
  });

  it("falls back to the task meta for unknown kinds", () => {
    expect(metaOf("totally-unknown")).toBe(metaOf("task"));
  });
});
