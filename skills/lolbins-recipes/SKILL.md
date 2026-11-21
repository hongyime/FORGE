---
name: lolbins-recipes
description: "Windows Living-Off-The-Land binary recipes: deterministic execution patterns for certutil, bitsadmin, mshta, msiexec, regsvr32, rundll32, cmstp, installutil, msbuild, cscript, powershell, cmd, forfiles, pcwrun, syncappvpublishingserver. Used for download, execution, and bypass techniques."
---

# LOLBins Recipes

## When to use

Use this pack during post-exploitation phases when you need to execute commands on a Windows target using built-in binaries that bypass application whitelisting and EDR.

## Recipe categories

| Recipe | MITRE Technique | Purpose |
|--------|-----------------|---------|
| lolbin-certutil | T1105 | Download files |
| lolbin-bitsadmin | T1105 | Download files |
| lolbin-mshta | T1218.005 | Execute HTA files |
| lolbin-msiexec | T1218.007 | Execute MSI packages |
| lolbin-regsvr32 | T1218.010 | Execute COM objects |
| lolbin-rundll32 | T1218.011 | Execute DLL functions |
| lolbin-cmstp | T1218.003 | Execute INF files |
| lolbin-installutil | T1218.004 | Execute .NET assemblies |
| lolbin-msbuild | T1127.001 | Execute .NET projects |
| lolbin-cscript | T1059.007 | Execute VBScript/JScript |
| lolbin-powershell | T1059.001 | Execute PowerShell |
| lolbin-cmd | T1059.003 | Execute commands |
| lolbin-forfiles | T1202 | Execute via forfiles |
| lolbin-pcwrun | T1218 | Execute via PCWRun |
| lolbin-syncappvpublishingserver | T1218 | Execute via App-V |

## Safety limits

- `prior_state: target-authorization-confirmed` is mandatory
- Recipes are read-only checks unless explicitly authorized
- No persistence installed
