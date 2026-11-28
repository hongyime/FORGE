"use client";

import * as React from "react";

import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Settings } from "@/lib/types";

function State({ label, enabled }: { label: string; enabled: boolean | undefined }) {
  return (
    <div className="flex items-center justify-between border-b py-3 last:border-0">
      <span>{label}</span>
      <Badge variant="outline">{enabled ? "On" : "Off"}</Badge>
    </div>
  );
}

export default function SettingsPage() {
  const t = useTranslations("settingsPage");
  const [settings, setSettings] = React.useState<Settings | null>(null);
  const [error, setError] = React.useState("");
  React.useEffect(() => {
    api
      .settings()
      .then(setSettings)
      .catch((cause) => setError((cause as Error).message));
  }, []);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("title")}</h1>
        <p className="text-muted-foreground text-sm">{t("subtitle")} . Read-only status</p>
      </div>
      {error && (
        <p role="alert" className="text-destructive text-sm">
          Unable to load system settings: {error}
        </p>
      )}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Runtime state</CardTitle>
        </CardHeader>
        <CardContent>
          {settings ? (
            <>
              <State label="Traffic capture" enabled={settings.traffic_capture} />
              <State label="Automatic target feed" enabled={settings.feed_enabled} />
              <State label="Campaign admission" enabled={settings.campaign_enabled} />
              <State label="Agent traffic binding" enabled={settings.agent_traffic_binding} />
              <State label="LLM recording" enabled={settings.llm_record} />
              <State label="Web search" enabled={settings.web_search_enabled} />
              <div className="pt-3 text-muted-foreground text-sm">
                Workers: {settings.workers ?? "default"} . Search backend: {settings.web_search_backend}
              </div>
            </>
          ) : (
            <p className="text-muted-foreground">Loading settings...</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
