"use client";

import * as React from "react";

import {
  CpuIcon,
  FingerprintIcon,
  FlaskConicalIcon,
  KeyboardIcon,
  RadioTowerIcon,
  SearchIcon,
  ShieldAlertIcon,
} from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SettingCard, SettingToggleRow } from "@/components/ui/setting-card";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { type ChatSendMode, setChatSendMode, useChatSendMode, useChatSendModeOptions } from "@/lib/chat-send-mode";
import type { CurrentPersona, Settings } from "@/lib/types";

export default function SystemSettingsPage() {
  const t = useTranslations("settingsPage");
  const richTags = {
    b: (chunks: React.ReactNode) => <b>{chunks}</b>,
    br: () => <br />,
    code: (chunks: React.ReactNode) => <span className="font-mono">{chunks}</span>,
  };
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [feedEnabled, setFeedEnabled] = React.useState(true);
  const [campaignEnabled, setCampaignEnabled] = React.useState(true);
  const [credentialDiscovery, setCredentialDiscovery] = React.useState(true);
  const [browserCredentialConsent, setBrowserCredentialConsent] = React.useState(true);
  const [savingCredentials, setSavingCredentials] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // 操作约束注入范围(默认都开)。
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // 实验功能:noa 上下文压缩(默认关)。
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // LLM 调用预算: undefined/-1 = 无限, 0 = 禁用, N = 最多 N 次。
  const [llmBudget, setLlmBudget] = React.useState<number | undefined>(undefined);
  const [llmBudgetInput, setLlmBudgetInput] = React.useState("");
  const [savingLLMBudget, setSavingLLMBudget] = React.useState(false);
  // 纯前端偏好：不走 /api/settings，直接读写 localStorage。
  const sendMode = useChatSendMode();
  const sendModeOptions = useChatSendModeOptions();
  // Read-only persona/evasion status (plan UI-3); from campaign telemetry.
  const [persona, setPersona] = React.useState<CurrentPersona | null>(null);

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setFeedEnabled(s.feed_enabled !== false);
    setCampaignEnabled(s.campaign_enabled !== false);
    setCredentialDiscovery(s.credentials_discovery_enabled !== false);
    setBrowserCredentialConsent(s.credentials_browser_consent !== false);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setProxyInput(s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    setLlmBudget(s.llm_budget_per_task);
    if (s.llm_budget_per_task && s.llm_budget_per_task > 0) {
      setLlmBudgetInput(String(s.llm_budget_per_task));
    }
  }, []);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error(t("toast.workersInvalid"));
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success(t("toast.workersSaved"));
      })
      .catch((e) => toast.error(t("toast.saveFailed", { error: (e as Error).message })))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success(t("toast.pythonSaved"));
      })
      .catch((e) => toast.error(t("toast.saveFailed", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };
  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
  }, [apply]);

  React.useEffect(() => {
    api
      .campaignTelemetry()
      .then((tele) => setPersona(tele.current_persona ?? null))
      .catch(() => undefined);
  }, []);

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleFeed = (v: boolean) => {
    setFeedEnabled(v); // optimistic
    api
      .setSettings({ feed_enabled: v })
      .then(apply)
      .catch(() => setFeedEnabled(!v)); // revert on failure
  };

  const toggleCampaign = (v: boolean) => {
    setCampaignEnabled(v); // optimistic
    api
      .setSettings({ campaign_enabled: v })
      .then(apply)
      .catch(() => setCampaignEnabled(!v)); // revert on failure
  };

  const stopCredentialDiscovery = () => {
    setCredentialDiscovery(false);
    setSavingCredentials(true);
    api
      .setSettings({ credentials_discovery_enabled: false })
      .then(apply)
      .catch((e) => {
        setCredentialDiscovery(true);
        toast.error(t("toast.saveFailed", { error: (e as Error).message }));
      })
      .finally(() => setSavingCredentials(false));
  };

  const stopBrowserCredentialDiscovery = () => {
    setBrowserCredentialConsent(false);
    setSavingCredentials(true);
    api
      .setSettings({ credentials_browser_consent: false })
      .then(apply)
      .catch((e) => {
        setBrowserCredentialConsent(true);
        toast.error(t("toast.saveFailed", { error: (e as Error).message }));
      })
      .finally(() => setSavingCredentials(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? t("toast.bindingOn") : t("toast.bindingOff"));
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(t("toast.saveFailed", { error: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(v ? t("toast.noaOn") : t("toast.noaOff"));
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(t("toast.saveFailed", { error: (e as Error).message }));
      });
  };

  const saveLLMBudget = (value: number) => {
    setSavingLLMBudget(true);
    api
      .setSettings({ llm_budget_per_task: value })
      .then((s) => {
        apply(s);
        let msg: string;
        if (value === 0) msg = t("toast.llmBudgetOff");
        else if (value === -1) msg = t("toast.llmBudgetUnlimited");
        else msg = t("toast.llmBudgetSet", { count: value });
        toast.success(msg);
      })
      .catch((e) => {
        toast.error(t("toast.saveFailed", { error: (e as Error).message }));
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSavingLLMBudget(false));
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success(t("toast.webSearchSaved"));
      })
      .catch((e) => {
        toast.error(t("toast.saveFailed", { error: (e as Error).message }));
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success(t("toast.braveKeySaved"));
      })
      .catch((e) => toast.error(t("toast.saveFailed", { error: (e as Error).message })))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success(t("toast.tavilyKeySaved"));
      })
      .catch((e) => toast.error(t("toast.saveFailed", { error: (e as Error).message })))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? t("toast.proxySaved") : t("toast.proxyCleared"));
      })
      .catch((e) => toast.error(t("toast.saveFailed", { error: (e as Error).message })))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? t("toast.globalProxySaved") : t("toast.globalProxyCleared"));
      })
      .catch((e) => toast.error(t("toast.saveFailed", { error: (e as Error).message })))
      .finally(() => setSavingGlobalProxy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(t("toast.testSuccess", { backend: r.backend ?? "", count: r.count ?? 0 }));
        else toast.error(t("toast.testFailed", { error: r.error || t("toast.testUnknownError") }));
      })
      .catch((e) => toast.error(t("toast.testFailed", { error: (e as Error).message })))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  let llmBudgetLabel: string;
  if (llmBudget === 0) llmBudgetLabel = t("llmBudget.off");
  else if (llmBudget && llmBudget > 0) llmBudgetLabel = t("llmBudget.limited", { count: llmBudget });
  else llmBudgetLabel = t("llmBudget.unlimited");

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("title")}</h1>
        <p className="text-muted-foreground text-sm">{t("subtitle")}</p>
      </div>

      {/* 多列而非 grid：网络搜索卡片比其余高数倍，且高度随所选后端变化（brave/tavily
          的 key 输入是条件渲染）。grid 会按最高的一张撑满整行、在旁边留下大片空白，
          多列则自动按内容高度平衡填充。卡片间距靠 mb 而非 gap——多列布局下
          column-gap 只管列间距，行间距要由子元素自己给。 */}
      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <SettingCard
          icon={<RadioTowerIcon className="size-4" />}
          title={t("trafficCapture.title")}
          description={t.rich("trafficCapture.desc", richTags)}
        >
          <SettingToggleRow
            id="traffic-capture"
            label={trafficCapture ? t("trafficCapture.on") : t("trafficCapture.off")}
            checked={trafficCapture}
            disabled={!loaded || saving}
            onCheckedChange={toggleTraffic}
          />
        </SettingCard>

        <SettingCard
          icon={<RadioTowerIcon className="size-4" />}
          title={t("agentBinding.title")}
          description={t.rich("agentBinding.desc", richTags)}
          descriptionId="agent-traffic-binding-description"
        >
          <SettingToggleRow
            id="agent-traffic-binding"
            label={agentTrafficBinding ? t("agentBinding.on") : t("agentBinding.off")}
            checked={agentTrafficBinding}
            disabled={!loaded || saving}
            describedById="agent-traffic-binding-description"
            onCheckedChange={toggleAgentTrafficBinding}
          />
        </SettingCard>

        <SettingCard
          icon={<RadioTowerIcon className="size-4" />}
          title={t("globalProxy.title")}
          description={t.rich("globalProxy.desc", richTags)}
        >
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="font-normal text-muted-foreground text-sm">
              {t("globalProxy.addrLabel")}
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder={t("globalProxy.placeholder")}
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => setGlobalProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                {t("save")}
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim() ? t("globalProxy.configured") : t("globalProxy.notConfigured")}
            </p>
          </CardContent>
        </SettingCard>

        <SettingCard
          icon={<RadioTowerIcon className="size-4" />}
          title={t("feed.title")}
          description={t.rich("feed.desc", richTags)}
        >
          <SettingToggleRow
            id="feed-enabled"
            label={
              <>
                {t("feed.label")}
                {feedEnabled ? t("onSuffix") : t("offSuffix")}
              </>
            }
            checked={feedEnabled}
            disabled={!loaded}
            onCheckedChange={toggleFeed}
          />
          <SettingToggleRow
            id="campaign-enabled"
            bordered
            label={
              <>
                {t("campaign.label")}
                {campaignEnabled ? t("onSuffix") : t("offSuffix")}
              </>
            }
            hint={t("campaign.hint")}
            checked={campaignEnabled}
            disabled={!loaded}
            onCheckedChange={toggleCampaign}
          />
        </SettingCard>

        <SettingCard
          icon={<ShieldAlertIcon className="size-4" />}
          title={t("credentialDiscovery.title")}
          description={t("credentialDiscovery.desc")}
        >
          <CardContent className="flex items-center justify-between gap-4">
            <Label className="font-normal text-muted-foreground text-sm">
              {credentialDiscovery ? t("credentialDiscovery.discoveryOn") : t("credentialDiscovery.discoveryOff")}
            </Label>
            <Button
              variant="destructive"
              size="sm"
              disabled={!loaded || !credentialDiscovery || savingCredentials}
              onClick={stopCredentialDiscovery}
            >
              {t("credentialDiscovery.stopDiscovery")}
            </Button>
          </CardContent>
          <CardContent className="flex items-center justify-between gap-4 border-t pt-4">
            <Label className="font-normal text-muted-foreground text-sm">
              {browserCredentialConsent ? t("credentialDiscovery.browserOn") : t("credentialDiscovery.browserOff")}
            </Label>
            <Button
              variant="destructive"
              size="sm"
              disabled={!loaded || !browserCredentialConsent || savingCredentials}
              onClick={stopBrowserCredentialDiscovery}
            >
              {t("credentialDiscovery.stopBrowser")}
            </Button>
          </CardContent>
        </SettingCard>

        <SettingCard
          icon={<ShieldAlertIcon className="size-4" />}
          title={t("constraints.title")}
          description={t.rich("constraints.desc", richTags)}
        >
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="font-normal text-muted-foreground text-sm">
                {t("constraints.injectPlanner")}
                {injectPlanner ? t("onSuffix") : t("offSuffix")}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="font-normal text-muted-foreground text-sm">
                {t("constraints.injectWorker")}
                {injectWorker ? t("onSuffix") : t("offSuffix")}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </SettingCard>

        <SettingCard
          icon={<CpuIcon className="size-4" />}
          title={t("llmBudget.title")}
          description={t.rich("llmBudget.desc", richTags)}
        >
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="llm-budget" className="font-normal text-muted-foreground text-sm">
              {llmBudgetLabel}
            </Label>
            <Switch
              id="llm-budget"
              checked={llmBudget !== 0}
              disabled={!loaded || savingLLMBudget}
              onCheckedChange={(v) => {
                setLlmBudget(v ? -1 : 0); // on = unlimited, off = 0 (no LLM)
                saveLLMBudget(v ? -1 : 0);
              }}
            />
          </CardContent>
          {llmBudget !== 0 && (
            <CardContent className="flex flex-col gap-3 border-t pt-4">
              <Label htmlFor="llm-budget-limit" className="font-normal text-muted-foreground text-sm">
                {t("llmBudget.limitLabel")}
              </Label>
              <div className="flex items-center gap-2">
                <Input
                  id="llm-budget-limit"
                  type="number"
                  min={1}
                  className="w-32 font-mono text-sm"
                  placeholder={t("llmBudget.limitPlaceholder")}
                  value={llmBudgetInput}
                  disabled={!loaded || savingLLMBudget}
                  onChange={(e) => setLlmBudgetInput(e.target.value)}
                />
                <Button
                  onClick={() => {
                    const n = parseInt(llmBudgetInput, 10);
                    if (n > 0) {
                      setLlmBudget(n);
                      saveLLMBudget(n);
                    }
                  }}
                  disabled={!loaded || savingLLMBudget}
                >
                  {t("save")}
                </Button>
                <Button
                  variant="outline"
                  onClick={() => {
                    setLlmBudget(-1);
                    setLlmBudgetInput("");
                    saveLLMBudget(-1);
                  }}
                  disabled={!loaded || savingLLMBudget || llmBudget === -1}
                >
                  {t("llmBudget.unlimitedButton")}
                </Button>
              </div>
            </CardContent>
          )}
        </SettingCard>

        <SettingCard
          icon={<FlaskConicalIcon className="size-4" />}
          title={t("experimental.title")}
          description={t.rich("experimental.desc", richTags)}
        >
          <SettingToggleRow
            id="noa-compaction"
            label={
              <>
                {t("experimental.noaLabel")}
                {noaCompaction ? t("onSuffix") : t("offSuffix")}
              </>
            }
            checked={noaCompaction}
            disabled={!loaded}
            onCheckedChange={toggleNoaCompaction}
          />
        </SettingCard>

        <SettingCard
          icon={<SearchIcon className="size-4" />}
          title={t("webSearch.title")}
          description={t.rich("webSearch.desc", richTags)}
        >
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="font-normal text-muted-foreground text-sm">
                {webSearch ? t("webSearch.on") : t("webSearch.off")}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="font-normal text-muted-foreground text-sm">{t("webSearch.sourceLabel")}</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder={t("webSearch.sourcePlaceholder")} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">{t("webSearch.sourceDdgs")}</SelectItem>
                    <SelectItem value="brave-free">{t("webSearch.sourceBrave")}</SelectItem>
                    <SelectItem value="tavily">{t("webSearch.sourceTavily")}</SelectItem>
                    <SelectItem value="deepseek">{t("webSearch.sourceDeepseek")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="flex flex-col gap-2 rounded-md border border-border/60 bg-muted/30 p-3">
                <p className="font-medium text-sm">{t("webSearch.deepseekTitle")}</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {t.rich("webSearch.deepseekDesc1", richTags)}
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {t.rich("webSearch.deepseekDesc2", richTags)}
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">{t("webSearch.deepseekDesc3")}</p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="font-normal text-muted-foreground text-sm">
                  {t("webSearch.braveKeyLabel")}
                  {braveKeySet && <span className="ml-2 text-emerald-500 text-xs">{t("configured")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={
                      braveKeySet ? t("webSearch.braveKeyPlaceholderSet") : t("webSearch.braveKeyPlaceholderUnset")
                    }
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    {t("save")}
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-amber-700 text-xs dark:text-amber-400">{t("webSearch.braveNeedsKey")}</p>
                )}
                <p className="text-muted-foreground text-xs">{t("webSearch.braveQuota")}</p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="font-normal text-muted-foreground text-sm">
                  {t("webSearch.tavilyKeyLabel")}
                  {tavilyKeySet && <span className="ml-2 text-emerald-500 text-xs">{t("configured")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={
                      tavilyKeySet ? t("webSearch.tavilyKeyPlaceholderSet") : t("webSearch.tavilyKeyPlaceholderUnset")
                    }
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    {t("save")}
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-amber-700 text-xs dark:text-amber-400">{t("webSearch.tavilyNeedsKey")}</p>
                )}
                <p className="text-muted-foreground text-xs">{t("webSearch.tavilyGetKey")}</p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="font-normal text-muted-foreground text-sm">
                  {t("webSearch.proxyLabel")}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder={t("webSearch.proxyPlaceholder")}
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => setProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                    {t("save")}
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">{t("webSearch.proxyHint")}</p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">{t("webSearch.testHint")}</p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? t("webSearch.testRunning") : t("webSearch.testButton")}
                </Button>
              </div>
            )}
          </CardContent>
        </SettingCard>

        <SettingCard
          icon={<RadioTowerIcon className="size-4" />}
          title={t("python.title")}
          description={t.rich("python.desc", richTags)}
        >
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder={t("python.placeholder")}
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                {t("python.detect")}
              </Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                {t("save")}
              </Button>
            </div>
          </CardContent>
        </SettingCard>

        <SettingCard
          icon={<CpuIcon className="size-4" />}
          title={t("workers.title")}
          description={t.rich("workers.desc", richTags)}
        >
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                {t("save")}
              </Button>
            </div>
          </CardContent>
        </SettingCard>

        <SettingCard
          icon={<KeyboardIcon className="size-4" />}
          title={t("sendKey.title")}
          description={t.rich("sendKey.desc", richTags)}
        >
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="font-normal text-muted-foreground text-sm">
              {t("sendKey.label")}
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {sendModeOptions.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </SettingCard>
        <SettingCard
          icon={<FingerprintIcon className="size-4" />}
          title={t("persona.title")}
          description={t("persona.desc")}
        >
          <CardContent className="flex flex-col gap-2 text-sm">
            {persona ? (
              <>
                <div className="flex items-center justify-between gap-4">
                  <span className="text-muted-foreground">{t("persona.indexLabel")}</span>
                  <span className="font-mono">
                    {persona.persona_index} ({persona.tls_target})
                  </span>
                </div>
                <div className="flex items-center justify-between gap-4">
                  <span className="text-muted-foreground">{t("persona.langLabel")}</span>
                  <span className="font-mono">{persona.accept_language}</span>
                </div>
                <div className="flex flex-col gap-1">
                  <span className="text-muted-foreground">{t("persona.uaLabel")}</span>
                  <span className="break-all font-mono text-xs">{persona.user_agent}</span>
                </div>
                <div className="flex items-center justify-between gap-4">
                  <span className="text-muted-foreground">{t("persona.uaFpLabel")}</span>
                  <span className="font-mono text-xs">{persona.ua_fingerprint}</span>
                </div>
                <div className="flex items-center justify-between gap-4">
                  <span className="text-muted-foreground">{t("persona.ja3Label")}</span>
                  <span className="font-mono text-xs">{persona.ja3 ? persona.ja3 : t("persona.ja3Pending")}</span>
                </div>
              </>
            ) : (
              <p className="text-muted-foreground">{t("persona.empty")}</p>
            )}
          </CardContent>
        </SettingCard>
      </div>
    </div>
  );
}
