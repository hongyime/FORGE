"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { useTranslations } from "next-intl";

import { ProviderGuide } from "@/components/llm/provider-guide";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";

export default function SetupPage() {
  const router = useRouter();
  const t = useTranslations("auth");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);

  const [unavailable, setUnavailable] = useState(false);
  const [showGuide, setShowGuide] = useState(false);

  useEffect(() => {
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login");
      })
      .catch((err) => {
        setError(
          err instanceof Error && err.message
            ? err.message
            : t("setup.errorBackend"),
        );
        setUnavailable(true);
      })
      .finally(() => setChecking(false));
  }, [router, t]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError(t("setup.errorMismatch"));
      return;
    }
    if (password.length < 8) {
      setError(t("setup.errorTooShort"));
      return;
    }
    setLoading(true);
    setError("");
    try {
      await api.initPassword(password);
      setShowGuide(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("setup.errorInit"));
    } finally {
      setLoading(false);
    }
  }

  if (checking) return null;

  return (
    <div className="flex h-dvh">
      {/* Left panel */}
      <div className="hidden flex-col items-center justify-center bg-primary p-12 text-center lg:flex lg:w-1/3">
        <div className="relative flex items-center justify-center">
          <div className="absolute size-80 rounded-full border border-primary-foreground/10" />
          <div className="absolute size-60 rounded-full border border-primary-foreground/15" />
          <div className="absolute size-40 rounded-full border border-primary-foreground/20" />
          <span className="relative font-semibold text-5xl text-primary-foreground tracking-tight">
            FORGE
          </span>
        </div>
      </div>

      {/* Right panel */}
      <div className="flex w-full items-center justify-center bg-background p-8 lg:w-2/3">
        <div className="w-full max-w-md space-y-10 py-24 lg:py-32">
          <div className="space-y-4 text-center">
            <h2 className="font-medium text-2xl tracking-tight">
              {unavailable ? t("setup.unavailableTitle") : t("setup.title")}
            </h2>
            <p className="mx-auto max-w-xl text-muted-foreground">
              {unavailable ? t("setup.unavailableDesc") : t("setup.desc")}
            </p>
          </div>
          {unavailable ? (
            <div className="flex flex-col gap-4">
              {error && (
                <p className="text-center text-destructive text-sm">{error}</p>
              )}
              <Button
                type="button"
                className="w-full"
                onClick={() => window.location.reload()}
              >
                {t("setup.retry")}
              </Button>
            </div>
          ) : (
            !showGuide && (
              <form onSubmit={handleSubmit} className="flex flex-col gap-4">
                <div className="space-y-1.5">
                  <Label htmlFor="password">{t("setup.newPassword")}</Label>
                  <Input
                    id="password"
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={t("setup.newPasswordPlaceholder")}
                    autoComplete="new-password"
                    autoFocus
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="confirm">{t("setup.confirmPassword")}</Label>
                  <Input
                    id="confirm"
                    type="password"
                    value={confirm}
                    onChange={(e) => setConfirm(e.target.value)}
                    placeholder={t("setup.confirmPlaceholder")}
                    autoComplete="new-password"
                  />
                </div>
                {error && <p className="text-destructive text-sm">{error}</p>}
                <Button
                  type="submit"
                  className="w-full"
                  disabled={loading || !password || !confirm}
                >
                  {loading ? t("setup.submitting") : t("setup.submit")}
                </Button>
              </form>
            )
          )}
          <ProviderGuide
            open={showGuide}
            onOpenChange={(o) => {
              if (o) return;
              setShowGuide(false);
              router.replace("/function/tasks");
            }}
            onFinish={() => {
              setShowGuide(false);
              router.replace("/function/tasks");
            }}
          />
        </div>
      </div>
    </div>
  );
}
