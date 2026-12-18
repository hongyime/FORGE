"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";

const loginProviders = [
  { id: "codex", label: "ChatGPT / Codex" },
  { id: "claude", label: "Claude" },
] as const;

type Pending = { provider: string; state: string };

export function ProviderSignIn({ onSignedIn }: { onSignedIn: () => void }) {
  const [pending, setPending] = React.useState<Pending | null>(null);
  const [name, setName] = React.useState("");
  const [model, setModel] = React.useState("");
  const [code, setCode] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  async function start(provider: string) {
    setBusy(true);
    setError("");
    try {
      const started = await api.oauthLogin(provider);
      setPending({ provider, state: started.state });
      window.open(started.authorize_url, "_blank", "noopener");
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function complete() {
    if (!pending) return;
    setBusy(true);
    setError("");
    try {
      await api.oauthComplete(pending.provider, { state: pending.state, code, name, model });
      setPending(null);
      setCode("");
      onSignedIn();
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {loginProviders.map((p) => (
          <Button key={p.id} disabled={busy} onClick={() => void start(p.id)} size="sm" variant="outline">
            Sign in to {p.label}
          </Button>
        ))}
      </div>
      {pending && (
        <div className="space-y-2 rounded-md border p-3">
          <p className="text-muted-foreground text-xs">
            Finish the sign-in in the opened tab, then paste the authorization code here.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="h-8 w-44"
              onChange={(e) => setName(e.target.value)}
              placeholder="Profile name"
              value={name}
            />
            <Input
              className="h-8 w-44"
              onChange={(e) => setModel(e.target.value)}
              placeholder="Model id"
              value={model}
            />
            <Input
              className="h-8 w-60"
              onChange={(e) => setCode(e.target.value)}
              placeholder="Authorization code"
              value={code}
            />
            <Button disabled={busy || !code || !name || !model} onClick={() => void complete()} size="sm">
              Complete sign-in
            </Button>
            <Button disabled={busy} onClick={() => setPending(null)} size="sm" variant="ghost">
              Cancel
            </Button>
          </div>
        </div>
      )}
      {error && <p className="text-destructive text-xs">{error}</p>}
    </div>
  );
}
