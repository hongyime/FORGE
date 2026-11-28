---
name: chain-recipes
description: "Multi-step exploit chains linking initial access to privilege escalation and lateral movement. Each chain is a deterministic recipe sequence: Web->RCE->Privesc (Linux/Windows), Container Escape, AD Kerberoast->DCSync->DA, Cloud Instance->Metadata->Account."
---

# Exploit Chain Recipes

## When to use

Use these chains when you have completed initial recon and need a tested path from foothold to objective. Each chain combines multiple recipes into a deterministic sequence.

## Chains

| Chain | Entry Point | Objective | Steps |
|-------|-------------|-----------|-------|
| chain-web-to-root-linux | Web RCE | Root shell | RCE -> linpeas -> GTFOBins |
| chain-web-to-system-windows | Web RCE | SYSTEM shell | RCE -> winPEAS -> Token abuse |
| chain-container-escape | Container root | Host root | Docker socket -> mount -> chroot |
| chain-ad-kerberoast-to-da | Domain user | Domain Admin | Kerberoast -> DCSync -> DA |
| chain-cloud-pivot | Cloud instance | Account takeover | Metadata -> credentials -> pivot |

## Safety

Each chain requires explicit authorization at the `needs_llm: true` handoff points. Chains do not auto-execute without planner approval.
