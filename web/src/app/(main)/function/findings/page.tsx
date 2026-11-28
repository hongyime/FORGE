"use client";

import * as React from "react";

import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { Finding } from "@/lib/types";

export default function FindingsPage() {
  const t = useTranslations("findings");
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    api
      .findings()
      .then(setFindings)
      .catch((cause) => setError((cause as Error).message));
  }, []);
  const exportFindings = () =>
    api
      .exportFindings({ format: "csv", scope: "all" })
      .catch((cause) => toast.error(t("toast.exportFailed", { error: (cause as Error).message })));

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("title")}</h1>
          <p className="text-muted-foreground text-sm">{t("subtitle")}</p>
        </div>
        <Button variant="outline" onClick={exportFindings}>
          {t("export")}
        </Button>
      </div>
      {error && (
        <p role="alert" className="text-destructive text-sm">
          Unable to load findings: {error}
        </p>
      )}
      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("table.colSeverity")}</TableHead>
                <TableHead>{t("table.colName")}</TableHead>
                <TableHead>{t("table.colAsset")}</TableHead>
                <TableHead>{t("table.colStatus")}</TableHead>
                <TableHead>{t("table.colTime")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {findings.map((finding) => (
                <TableRow key={finding.id}>
                  <TableCell>
                    <StatusBadge domain="severity" value={finding.severity} />
                  </TableCell>
                  <TableCell>
                    <p className="font-medium">{finding.name || finding.vulnclass}</p>
                    <p className="text-muted-foreground text-xs">{finding.summary}</p>
                  </TableCell>
                  <TableCell>{finding.assets?.map((asset) => asset.label).join(", ") || "--"}</TableCell>
                  <TableCell>{finding.status}</TableCell>
                  <TableCell className="text-muted-foreground">{finding.ts}</TableCell>
                </TableRow>
              ))}
              {!findings.length && (
                <TableRow>
                  <TableCell colSpan={5} className="py-10 text-center text-muted-foreground">
                    {t("empty")}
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
