"use client";

import * as React from "react";

import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { NotificationChannel, NotificationMeta } from "@/lib/types";

export default function NotifyPage() {
  const t = useTranslations("notifyPage");
  const [meta, setMeta] = React.useState<NotificationMeta | null>(null);
  const [channels, setChannels] = React.useState<NotificationChannel[]>([]);
  const [error, setError] = React.useState("");
  React.useEffect(() => {
    Promise.all([api.notifyMeta(), api.notifyChannels()])
      .then(([nextMeta, nextChannels]) => {
        setMeta(nextMeta);
        setChannels(nextChannels);
      })
      .catch((cause) => setError((cause as Error).message));
  }, []);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("title")}</h1>
        <p className="text-muted-foreground text-sm">{t("subtitle")} · Read-only delivery status</p>
      </div>
      {error && (
        <p role="alert" className="text-destructive text-sm">
          Unable to load notification status: {error}
        </p>
      )}
      {meta && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <Card>
            <CardContent className="p-4">
              Master switch <strong className="block">{meta.enabled ? "On" : "Off"}</strong>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              Channels{" "}
              <strong className="block">
                {meta.stats.channels_on} / {meta.stats.channels}
              </strong>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              Sent today <strong className="block">{meta.stats.sent_today}</strong>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              Failed <strong className="block">{meta.stats.failed}</strong>
            </CardContent>
          </Card>
        </div>
      )}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Channels</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Timing</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Rate limit</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {channels.map((channel) => (
                <TableRow key={channel.id}>
                  <TableCell>{channel.name}</TableCell>
                  <TableCell>{channel.kind}</TableCell>
                  <TableCell>{channel.mode}</TableCell>
                  <TableCell>
                    <Badge variant="outline">{channel.enabled ? "Enabled" : "Disabled"}</Badge>
                  </TableCell>
                  <TableCell>{channel.rate_per_min || "Unlimited"}</TableCell>
                </TableRow>
              ))}
              {!channels.length && (
                <TableRow>
                  <TableCell colSpan={5} className="py-10 text-center text-muted-foreground">
                    No notification channels configured.
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
