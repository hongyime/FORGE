import { useCallback, useEffect, useMemo, useState } from "react";

import { useTranslations } from "next-intl";

import { api } from "@/lib/api";
import type { Agent } from "@/lib/types";

const SYSTEM_SEEDED_AGENT_KEYS = new Set(["retester"]);

function isSystemSeeded(agent: { key: string; builtin?: boolean }): boolean {
  return !!agent.builtin || SYSTEM_SEEDED_AGENT_KEYS.has(agent.key);
}

export function useAgentLabels() {
  const t = useTranslations("builtinAgents");

  return useMemo(() => {
    const name = (agent: {
      key: string;
      name: string;
      builtin?: boolean;
    }): string => {
      if (isSystemSeeded(agent) && t.has(`${agent.key}.name`))
        return t(`${agent.key}.name`);
      return agent.name;
    };

    const description = (agent: {
      key: string;
      description?: string;
      builtin?: boolean;
    }): string => {
      if (isSystemSeeded(agent) && t.has(`${agent.key}.description`))
        return t(`${agent.key}.description`);
      return agent.description ?? "";
    };

    const nameByKey = (
      key: string,
      lookup: (
        key: string,
      ) => { key: string; name: string; builtin?: boolean } | undefined,
    ): string => {
      const agent = lookup(key);

      return (agent && name(agent)) || key;
    };

    const varLabel = (
      agentKey: string,
      builtin: boolean,
      varName: string,
      fallback: string,
    ): string => {
      if (
        (builtin || SYSTEM_SEEDED_AGENT_KEYS.has(agentKey)) &&
        t.has(`${agentKey}.vars.${varName}`)
      ) {
        return t(`${agentKey}.vars.${varName}`);
      }
      return fallback;
    };

    return { name, description, nameByKey, varLabel };
  }, [t]);
}

let agentListPromise: Promise<Agent[]> | null = null;
function loadAgentList(): Promise<Agent[]> {
  if (!agentListPromise) {
    agentListPromise = api.agents().catch((err) => {
      agentListPromise = null;
      throw err;
    });
  }
  return agentListPromise;
}

export function useAgentNameByKey(): (key: string) => string {
  const labels = useAgentLabels();
  const [agents, setAgents] = useState<Map<string, Agent>>(() => new Map());
  useEffect(() => {
    let alive = true;
    loadAgentList()
      .then((list) => {
        if (alive) setAgents(new Map(list.map((a) => [a.key, a])));
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);
  return useCallback(
    (key: string) => labels.nameByKey(key, (k) => agents.get(k)),
    [labels, agents],
  );
}
