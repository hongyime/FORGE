"use client";

import * as React from "react";

import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { TrafficResp } from "@/lib/types";

export default function TrafficPage() {
  const t = useTranslations("traffic");
  const [traffic, setTraffic] = React.useState<TrafficResp | null>(null);
  const [error, setError] = React.useState("");
  React.useEffect(() => {
    api
      .traffic(0, 100)
      .then(setTraffic)
      .catch((cause) => setError((cause as Error).message));
  }, []);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("title")}</h1>
        <p className="text-muted-foreground text-sm">{t("subtitle")}</p>
      </div>
      {error && (
        <p role="alert" className="text-destructive text-sm">
          Unable to load traffic: {error}
        </p>
      )}
      {traffic && (
        <p className="text-muted-foreground text-sm">
          {traffic.enabled ? t("recording") : t("stopped")} · {traffic.count ?? 0} recorded exchanges
        </p>
      )}
      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("table.time")}</TableHead>
                <TableHead>Host</TableHead>
                <TableHead>{t("table.method")}</TableHead>
                <TableHead>URL</TableHead>
                <TableHead>{t("table.status")}</TableHead>
                <TableHead>{t("table.respLen")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {traffic?.exchanges?.map((exchange) => (
                <TableRow key={exchange.id}>
                  <TableCell className="text-muted-foreground">{exchange.ts}</TableCell>
                  <TableCell className="font-mono text-xs">{exchange.host}</TableCell>
                  <TableCell>
                    <Badge variant="outline">{exchange.method}</Badge>
                  </TableCell>
                  <TableCell className="max-w-md truncate font-mono text-xs">{exchange.url}</TableCell>
                  <TableCell>{exchange.status}</TableCell>
                  <TableCell className="text-right tabular-nums">{exchange.resp_len}</TableCell>
                </TableRow>
              ))}
              {traffic && !traffic.exchanges?.length && (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground">
                    {t("table.empty")}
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
