---
name: soc-incident-triage
description: >-
  Domain workflow for parsing Syslog, Windows Event Logs, and Auth logs,
  suppressing SOC alert fatigue (>70% noise), correlating multi-stage attack
  chains across hosts/IPs/users, validating MITRE ATT&CK Enterprise mappings,
  and drafting SOC incident tickets. Use whenever building or modifying parsers,
  correlation rules, MITRE mapping, or chatbot grounding in this repository.
---

# SOC Incident Triage & Alert Correlation

## Supported Log Sources & Key Signals

1. **Syslog / Network / Firewall / WAF / VPN** (`RFC 3164`, `RFC 5424`, key-value):
   - Extract: `timestamp`, `host`, `program`/`source`, `src_ip`, `dst_ip`, `dst_port`, `user`, `action` (`ALLOW`, `DENY`, `BLOCK`, `DROP`), `uri`/payload, `severity`.
   - Common noise to suppress/collapse: repeated port-scan drops from external scanners without follow-up auth/session, benign health checks, NTP/DNS routine chatter, duplicate WAF bot 403 bursts.
2. **Auth Logs** (`/var/log/auth.log`, SSH, sudo, PAM, VPN auth):
   - Extract: `Failed password`, `Accepted password`/`publickey`, `Invalid user`, `sudo:` privilege escalation, `useradd`/`usermod`, SSH tunneling/port-forwarding.
   - High-signal sequence: N failed logins (`T1110` Brute Force) followed by `Accepted` (`T1078` Valid Accounts) from same `src_ip`, then `sudo`/`su` (`T1548.003`).
3. **Windows Event Logs** (JSON / XML / EVTX-exported CSV / normalized Sysmon):
   - Key Security Event IDs:
     - `4625`: Failed logon (`T1110`)
     - `4624`: Successful logon (check LogonType `3` Network / `10` RemoteInteractive for `T1021` Lateral Movement, `T1078`)
     - `4672`: Special privileges assigned (`T1078` / `T1068`)
     - `4688` / Sysmon `1`: Process creation (check encoded PowerShell `-enc` -> `T1059.001`, `whoami`/`net user`/`nltest` -> `T1087`/`T1016`, `rundll32`/`mshta` -> `T1218`)
     - `4698`: Scheduled task created (`T1053.005`)
     - `4720` / `4728` / `4732`: Account created / added to privileged group (`T1136`, `T1098`)
     - `1102`: Audit log cleared (`T1070.001`)
     - `7045`: New service installed (`T1543.003`)

## Correlation Rules (Entity + Time-Window Graph)

- Group events within a configurable correlation window (default 30–120 minutes) sharing pivot entities: `src_ip`, `user`, `host`, or `session_id`.
- Order correlated events chronologically into MITRE tactic progression (`Initial Access` → `Execution` → `Persistence` → `Privilege Escalation` → `Defense Evasion` → `Credential Access` → `Discovery` → `Lateral Movement` → `Collection` → `Exfiltration` / `Impact`).
- Compute incident priority (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) from: kill-chain stage count, privileged account involvement, successful auth after brute force, lateral movement across ≥ 2 hosts, and persistence/defense-evasion indicators.

## MITRE ATT&CK Verification Rule

- Validate every `technique_id` against `data/mitre/enterprise_index.json` before emitting responses.
- Include exact `technique_id`, `technique_name`, `tactic`, `evidence_event_ids`, and official `https://attack.mitre.org/techniques/...` URL.

## Incident Ticket Draft Format

Every incident ticket draft must include:
1. **Title & Priority** (`[P1/CRITICAL]` etc. + concise attack summary)
2. **Executive Summary** (what happened, timeframe, root entry vector)
3. **Compromised / Affected Assets** (exact hostnames, IPs, user accounts from logs)
4. **MITRE ATT&CK Attack Chain** (chronological stages with evidence lines)
5. **Containment & Remediation Steps** (ordered, actionable commands/actions for the on-duty admin: isolate host, revoke sessions/tokens, block IOC IPs, reset AD credentials, inspect persistence artifacts)
