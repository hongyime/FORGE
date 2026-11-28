"use client";

import * as React from "react";

import { ArrowLeftIcon, Loader2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

import {
  buildGuidePayload,
  CLI_ADAPTERS,
  cliAdapterOf,
  defaultGuideName,
  type GuideForm,
  type GuideFormError,
  type GuideProvider,
  isCliProvider,
  resolveFormat,
  validateForm,
} from "./provider-guide-state";

const CLI_OPTION_KEYS: Record<string, string> = {
  codex: "codexCli",
  claude: "claudeCli",
  gemini: "geminiCli",
  opencode: "opencodeCli",
  pi: "piCli",
  agy: "agyCli",
  copilot: "copilotCli",
  "kiro-cli": "kiroCli",
};

const PROVIDER_OPTIONS: { id: GuideProvider; key: string }[] = [
  { id: "anthropic", key: "anthropic" },
  { id: "openai", key: "openai" },
  { id: "openai-responses", key: "openaiResponses" },
  { id: "custom", key: "custom" },
  ...CLI_ADAPTERS.map((c) => ({
    id: c.provider,
    key: CLI_OPTION_KEYS[c.adapter],
  })),
];

export function ProviderGuide({
  open,
  onOpenChange,
  onFinish,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;

  onFinish: (configured: boolean) => void;
}) {
  const t = useTranslations("llmGuide");
  const [step, setStep] = React.useState(0);
  const [form, setForm] = React.useState<GuideForm>({
    provider: "anthropic",
    name: "",
    apiKey: "",
    baseUrl: "",
    proxy: "",
    model: "",
  });
  const [error, setError] = React.useState<GuideFormError | null>(null);
  const [models, setModels] = React.useState<string[]>([]);
  const [loadingModels, setLoadingModels] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  const finishedRef = React.useRef(false);

  React.useEffect(() => {
    if (!open) return;
    setStep(0);
    setForm({
      provider: "anthropic",
      name: "",
      apiKey: "",
      baseUrl: "",
      proxy: "",
      model: "",
    });
    setError(null);
    setModels([]);
    setLoadingModels(false);
    setTesting(false);
    setSaving(false);
    finishedRef.current = false;
  }, [open]);

  function chooseProvider(p: GuideProvider) {
    setForm((f) => ({
      ...f,
      provider: p,
      name:
        f.name && f.name !== defaultGuideName(f.provider)
          ? f.name
          : defaultGuideName(p),
    }));
    setError(null);
    setStep(1);
  }

  const isCustom = form.provider === "custom";
  const isCli = isCliProvider(form.provider);

  async function loadModels() {
    if (loadingModels) return;
    setLoadingModels(true);
    try {
      const r = await api.fetchLLMModels(
        resolveFormat(form.provider),
        isCustom ? form.baseUrl.trim() : "",
        form.apiKey,
        form.proxy.trim(),
      );
      if (r.ok && r.models && r.models.length > 0) {
        setModels(r.models);
        toast.success(t("models.loaded", { n: r.models.length }));
      } else {
        toast.error(
          t("models.failed", { error: r.error ?? t("test.unknown") }),
        );
      }
    } catch (e) {
      toast.error(t("models.failed", { error: (e as Error).message }));
    } finally {
      setLoadingModels(false);
    }
  }

  async function testConnection() {
    if (testing) return;
    setTesting(true);
    try {
      if (isCli) {
        const r = await api.llmCliProbe(
          cliAdapterOf(form.provider) ?? undefined,
        );
        if (r.ready) {
          toast.success(
            t("cliProbe.ready", { version: r.version || r.adapter }),
          );
        } else {
          toast.error(
            t("cliProbe.notReady", { hint: r.hint || t("test.unknown") }),
          );
        }
        return;
      }

      const r = await api.testLLM(
        resolveFormat(form.provider),
        form.model.trim(),
        isCustom ? form.baseUrl.trim() : "",
        form.apiKey,
        form.proxy.trim(),
        "",
        "",
        undefined,
        true,
        "",
      );
      if (r.ok) {
        toast.success(
          t("test.ok", {
            latency: r.latency_ms ?? "?",
            model: r.model ?? form.model.trim(),
          }),
          {
            description: r.reply
              ? t("test.reply", { reply: r.reply })
              : undefined,
          },
        );
      } else {
        toast.error(t("test.failed", { error: r.error ?? t("test.unknown") }));
      }
    } catch (e) {
      toast.error(t("test.failed", { error: (e as Error).message }));
    } finally {
      setTesting(false);
    }
  }

  async function save() {
    if (saving) return;
    const code = validateForm(form);
    if (code) {
      setError(code);
      return;
    }
    setError(null);
    setSaving(true);
    try {
      const { id } = await api.saveLLMProfile(buildGuidePayload(form));
      await api.activateLLMProfile(String(id));
      finishedRef.current = true;
      toast.success(
        t("toast.saved", {
          name: (form.name.trim() || defaultGuideName(form.provider)).trim(),
        }),
      );
      onOpenChange(false);
      onFinish(true);
    } catch (e) {
      toast.error(t("toast.saveFailed", { msg: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  function skip() {
    finishedRef.current = true;
    onOpenChange(false);
    onFinish(false);
  }

  function handleClose(next: boolean) {
    if (next) return;
    if (!finishedRef.current) {
      finishedRef.current = true;
      onOpenChange(false);
      onFinish(false);
      return;
    }
    onOpenChange(false);
  }

  const validationMsg = error ? t(`error.${error}`) : "";

  return (
    <Dialog open={open} onOpenChange={handleClose}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("title")}</DialogTitle>
          <DialogDescription>{t("subtitle")}</DialogDescription>
        </DialogHeader>

        {step === 0 ? (
          <div className="grid gap-2">
            {PROVIDER_OPTIONS.map((o) => (
              <Button
                key={o.id}
                type="button"
                variant={form.provider === o.id ? "secondary" : "outline"}
                className="h-auto w-full flex-col items-start gap-0.5 py-3 text-left"
                onClick={() => chooseProvider(o.id)}
              >
                <span className="font-medium text-sm">
                  {t(`provider.${o.key}.name`)}
                </span>
                <span className="text-muted-foreground text-xs">
                  {t(`provider.${o.key}.desc`)}
                </span>
              </Button>
            ))}
          </div>
        ) : (
          <div className="grid gap-4">
            <div className="grid gap-2">
              <Label htmlFor="pg-name">{t("name.label")}</Label>
              <Input
                id="pg-name"
                value={form.name}
                onChange={(e) =>
                  setForm((f) => ({ ...f, name: e.target.value }))
                }
                placeholder={t("name.placeholder")}
              />
            </div>

            {!isCli && (
              <div className="grid gap-2">
                <Label htmlFor="pg-key">{t("apiKey.label")}</Label>
                <Input
                  id="pg-key"
                  type="password"
                  value={form.apiKey}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, apiKey: e.target.value }))
                  }
                  placeholder={t("apiKey.placeholder")}
                  autoComplete="off"
                />
              </div>
            )}
            {isCli && (
              <p className="text-muted-foreground text-xs">{t("cli.hint")}</p>
            )}

            {isCustom && (
              <div className="grid gap-2">
                <Label htmlFor="pg-baseurl">{t("baseUrl.label")}</Label>
                <Input
                  id="pg-baseurl"
                  className="font-mono"
                  value={form.baseUrl}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, baseUrl: e.target.value }))
                  }
                  placeholder={t("baseUrl.placeholder")}
                />
                <p className="text-muted-foreground text-xs">
                  {t("baseUrl.hint")}
                </p>
              </div>
            )}

            {!isCli && (
              <div className="grid gap-2">
                <Label htmlFor="pg-proxy">{t("proxy.label")}</Label>
                <Input
                  id="pg-proxy"
                  value={form.proxy}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, proxy: e.target.value }))
                  }
                  placeholder={t("proxy.placeholder")}
                />
              </div>
            )}

            <div className="grid gap-2">
              <Label htmlFor="pg-model">{t("model.label")}</Label>
              <div className="flex gap-2">
                <Input
                  id="pg-model"
                  className="font-mono"
                  value={form.model}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, model: e.target.value }))
                  }
                  placeholder={t("model.placeholder")}
                />
                {!isCli && (
                  <Button
                    type="button"
                    variant="outline"
                    disabled={loadingModels}
                    onClick={() => void loadModels()}
                  >
                    {loadingModels && <Loader2Icon className="animate-spin" />}
                    {t("models.load")}
                  </Button>
                )}
              </div>
              {!isCli && models.length > 0 && (
                <Select
                  value={form.model || undefined}
                  onValueChange={(v) => setForm((f) => ({ ...f, model: v }))}
                >
                  <SelectTrigger aria-label={t("model.label")}>
                    <SelectValue placeholder={t("models.hint")} />
                  </SelectTrigger>
                  <SelectContent>
                    {models.map((m) => (
                      <SelectItem key={m} value={m}>
                        {m}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
              {error && (
                <p className="text-destructive text-sm">{validationMsg}</p>
              )}
            </div>
          </div>
        )}

        <DialogFooter className="sm:justify-between">
          <Button type="button" variant="ghost" size="sm" onClick={skip}>
            {t("skip")}
          </Button>
          <div className={cn("flex gap-2", step === 0 && "hidden")}>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setStep(0)}
            >
              <ArrowLeftIcon />
              {t("back")}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={saving}
              onClick={() => void testConnection()}
            >
              {testing ? t("test.testing") : t("test.run")}
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={saving}
              onClick={() => void save()}
            >
              {saving ? t("act.saving") : t("act.save")}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
