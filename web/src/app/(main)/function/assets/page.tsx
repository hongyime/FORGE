"use client";

import * as React from "react";

import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { Asset, Company } from "@/lib/types";

function assetName(asset: Asset) {
  return asset.url ?? asset.domain ?? asset.ip ?? asset.app_name ?? asset.service_name ?? "--";
}

export default function AssetsPage() {
  const t = useTranslations("assets");
  const [assets, setAssets] = React.useState<Asset[]>([]);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    Promise.all([api.assets("", 100), api.companies()])
      .then(([assetPage, companyList]) => {
        setAssets(assetPage.assets);
        setCompanies(companyList);
      })
      .catch((cause) => setError((cause as Error).message));
  }, []);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("title")}</h1>
        <p className="text-muted-foreground text-sm">Shared asset and company inventory</p>
      </div>
      {error && (
        <p role="alert" className="text-destructive text-sm">
          Unable to load the asset inventory: {error}
        </p>
      )}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Companies</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Scope</TableHead>
                <TableHead className="text-right">Assets</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {companies.map((company) => (
                <TableRow key={company.id}>
                  <TableCell>{company.name}</TableCell>
                  <TableCell className="text-muted-foreground">
                    {company.scope?.map((scope) => scope.raw).join(", ") || "--"}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{company.asset_count}</TableCell>
                </TableRow>
              ))}
              {!companies.length && (
                <TableRow>
                  <TableCell colSpan={3} className="py-8 text-center text-muted-foreground">
                    No companies recorded.
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Asset inventory</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Asset</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Last seen</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {assets.map((asset) => (
                <TableRow key={asset.id}>
                  <TableCell className="font-mono text-xs">{assetName(asset)}</TableCell>
                  <TableCell>
                    <Badge variant="outline">{asset.type}</Badge>
                  </TableCell>
                  <TableCell className="text-muted-foreground">{asset.last_seen}</TableCell>
                </TableRow>
              ))}
              {!assets.length && (
                <TableRow>
                  <TableCell colSpan={3} className="py-8 text-center text-muted-foreground">
                    No assets recorded.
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
