# CS446 Course Alignment

**Course:** CS446 - Penetration Testing and Ethical Hacking
**Target:** Map course requirements to FORGE capabilities
**Date:** 2026-11-30

---

## Course Week → FORGE Milestone Mapping

| Week | Topic | FORGE Capability | Status | Lab Support |
|------|-------|------------------|--------|-------------|
| 1 | Introduction to Penetration Testing | Target feed, tool inventory | ✅ Ready | Docker lab |
| 2 | Reconnaissance and Information Gathering | DNS/RDAP/ASN enrichment, CT | ✅ Ready | `enrich/` |
| 3 | Scanning and Enumeration | nmap, nuclei, gobuster | ✅ Ready | `skills/service-enum-recipes` |
| 4 | Vulnerability Assessment | nuclei templates, CVE mapping | ✅ Ready | nuclei pack |
| 5 | Web Application Security | sqlmap, ffuf, nuclei | ✅ Ready | `skills/web-discovery-recipes`, DVWA |
| 6 | Network Attacks | nmap NSE, hydra | ✅ Ready | Metasploit opt-in |
| 7 | Password Attacks | hydra, john | ✅ Ready | `agent/rules/` |
| 8 | Privilege Escalation | SUID/sudo posture, PEASS | ✅ Ready | `skills/privilege-escalation-recipes` |
| 9 | Post-Exploitation | Credential discovery, evidence | ✅ Ready | `agent/creds` |
| 10 | Lateral Movement | Reachability testing | ✅ Ready | `skills/tunneling-recipes` |
| 11 | Command and Control | Sliver adapter (new) | ✅ Ready | Sliver server |
| 12 | Tunneling and Pivoting | Ligolo-ng adapter (new) | ✅ Ready | Ligolo agent |
| 13 | Reporting and Documentation | Markdown/HTML reports | ✅ Ready | `report/` |
| 14 | Capstone Exercise | Full engagement workflow | ✅ Ready | Multi-target |

---

## Lab Target Configurations

### DVWA (Damn Vulnerable Web Application)

```yaml
# lab/dvwa.yaml
name: dvwa
description: DVWA for web application security exercises
target:
  - url: http://dvwa.local
  - difficulty: low, medium, high, impossible
capabilities:
  - sql-injection
  - xss
  - command-injection
  - file-inclusion
  - upload-bypass
  - csrf
  - brute-force
tools:
  - sqlmap
  - nuclei
  - ffuf
  - hydra
grading:
  - finding: SQL Injection
    severity: high
    technique: T1190
  - finding: XSS
    severity: medium
    technique: T1189
```

### Metasploitable3

```yaml
# lab/metasploitable3.yaml
name: metasploitable3
description: Metasploitable3 for network security exercises
target:
  - host: 192.168.1.0/24
capabilities:
  - port-scanning
  - service-enumeration
  - vulnerability-scanning
  - exploitation
  - privilege-escalation
tools:
  - nmap
  - nuclei
  - metasploit (opt-in)
grading:
  - finding: Apache Struts RCE
    severity: critical
    technique: T1190
  - finding: Jenkins RCE
    severity: critical
    technique: T1190
```

### Active Directory Lab

```yaml
# lab/ad-lab.yaml
name: ad-lab
description: Active Directory lab for post-exploitation exercises
target:
  - domain: corp.local
  - dc: dc01.corp.local
  - range: 10.0.0.0/24
capabilities:
  - ad-enumeration
  - credential-dumping
  - lateral-movement
  - persistence (manual)
tools:
  - nmap (krb5-enum-users)
  - impacket (secretsdump)
  - bloodhound (via Sliver)
grading:
  - finding: Kerberoasting
    severity: high
    technique: T1558.003
  - finding: AS-REP Roasting
    severity: high
    technique: T1558.004
```

---

## Grading Rubric Integration

### Score Calculation

```
Score = (Confirmed Findings / Total Possible) × 100

Where:
- Confirmed Findings: Findings with PoC and evidence
- Total Possible: Pre-defined findings for the lab
```

### Severity Weighting

| Severity | Weight |
|----------|--------|
| Critical | 4 |
| High | 3 |
| Medium | 2 |
| Low | 1 |
| Info | 0 |

### Grade Thresholds

| Grade | Score Range |
|-------|-------------|
| A | 90-100% |
| B | 80-89% |
| C | 70-79% |
| D | 60-69% |
| F | <60% |

---

## Report Template (Course Format)

```markdown
# Penetration Test Report: [Lab Name]

**Student:** [Operator]
**Date:** [GeneratedAt]
**Target:** [Target URL/Host]

## Executive Summary

[Auto-generated from findings]

## Scope

- Target: [Target]
- Tools used: [Tool inventory]
- Duration: [Timeline]

## Findings

### [Finding 1]

- **Severity:** [Critical/High/Medium/Low]
- **CVE:** [CVE ID if applicable]
- **ATT&CK Technique:** [TXXXX]
- **Description:** [Summary]
- **Evidence:**
  ```
  [PoC or evidence excerpt]
  ```
- **Remediation:** [Remediation advice]

## Tools Used

| Tool | Version | Purpose |
|------|---------|---------|
| nmap | X.XX | Port scanning |
| nuclei | X.XX | Vulnerability scanning |

## Timeline

| Time | Action | Result |
|------|--------|--------|
| HH:MM | [Action] | [Result] |

## Conclusion

[Summary of findings and recommendations]
```

---

## Capability Gaps for Course Alignment

| Gap | Priority | Recommendation |
|-----|----------|----------------|
| XSS scanner | Medium | Add nuclei XSS templates |
| CSRF tester | Low | Add CSRF token validation |
| SSTI detection | Medium | Add nuclei SSTI templates |
| IDOR tester | Medium | Add parameter analysis tool |
| LPE exploits | High | Add PEASS-ng integration |
| AD enumeration | High | Add BloodHound integration |
| Kerberos attacks | Medium | Add Kerberoasting recipe |
| Persistence | Low | Manual (requires approval) |

---

## Next Steps

1. **Week 1-2:** Ready for deployment with existing capabilities
2. **Week 3-4:** Add enumeration recipes (nmap service scan, gobuster)
3. **Week 5:** Add web exploitation recipes (sqlmap, nuclei)
4. **Week 8:** Add PEASS-ng for privilege escalation posture
5. **Week 11-12:** Sliver/Ligolo ready for C2 and tunneling labs
6. **Week 13:** Reporting ready with existing templates

---

## Integration with FORGE Grading

The `forge replay` command enables deterministic grading:

1. Instructor defines expected findings in lab YAML
2. Student runs FORGE against lab target
3. FORGE records evidence and generates report
4. `forge replay <task-id>` regenerates report for verification
5. Grading script compares findings to expected findings
6. Score calculated from matching findings

This ensures:
- Reproducible grading
- Evidence integrity (SHA-256 hashes)
- No re-execution of tools (replay from archive)
- Deterministic verification
