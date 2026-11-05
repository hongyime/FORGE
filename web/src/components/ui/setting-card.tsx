import * as React from "react";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

// SettingCard is the shared shell every System settings card repeated by hand:
// a break-avoiding card with an icon+title header and a description. The body is
// passed as children so each setting stays free to render its own toggle, input
// or conditional sub-content without a parameter explosion.
export function SettingCard({
  icon,
  title,
  description,
  descriptionId,
  children,
}: {
  icon: React.ReactNode;
  title: React.ReactNode;
  description: React.ReactNode;
  descriptionId?: string;
  children: React.ReactNode;
}) {
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          {icon}
          {title}
        </CardTitle>
        <CardDescription id={descriptionId}>{description}</CardDescription>
      </CardHeader>
      {children}
    </Card>
  );
}

// SettingToggleRow is the Label + Switch row repeated across the toggle cards.
// It renders inside a SettingCard's CardContent; pass `bordered` for the
// second-row variant that sits under a divider.
export function SettingToggleRow({
  id,
  label,
  checked,
  onCheckedChange,
  disabled,
  describedById,
  hint,
  bordered,
}: {
  id: string;
  label: React.ReactNode;
  checked: boolean;
  onCheckedChange: (v: boolean) => void;
  disabled?: boolean;
  describedById?: string;
  hint?: React.ReactNode;
  bordered?: boolean;
}) {
  return (
    <CardContent className={`flex items-center justify-between gap-4${bordered ? " border-t pt-4" : ""}`}>
      <div>
        <Label htmlFor={id} className="font-normal text-muted-foreground text-sm">
          {label}
        </Label>
        {hint ? <p className="mt-1 text-muted-foreground text-xs">{hint}</p> : null}
      </div>
      <Switch
        id={id}
        aria-describedby={describedById}
        checked={checked}
        disabled={disabled}
        onCheckedChange={onCheckedChange}
      />
    </CardContent>
  );
}
