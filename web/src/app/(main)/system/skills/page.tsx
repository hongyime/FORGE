"use client";

import * as React from "react";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { SkillItem } from "@/lib/types";

export default function SkillsPage() {
  const [skills, setSkills] = React.useState<SkillItem[]>([]);
  React.useEffect(() => {
    void api
      .skills()
      .then(setSkills)
      .catch(() => setSkills([]));
  }, []);
  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">Skills</h1>
        <p className="text-muted-foreground text-sm">Skill management is available through the programmatic API.</p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Skill inventory</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {skills.map((skill) => (
            <div key={skill.name} className="rounded-md border p-3 text-sm">
              <div className="font-medium font-mono">{skill.name}</div>
              <div className="text-muted-foreground text-xs">
                {skill.files?.length ?? 0} files . {skill.calls ?? 0} calls
              </div>
            </div>
          ))}
          {skills.length === 0 && <p className="text-muted-foreground text-sm">No skills found.</p>}
        </CardContent>
      </Card>
    </div>
  );
}
