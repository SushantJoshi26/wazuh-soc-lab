# Incident Report — Suspected Brute Force & Successful Unauthorized Logon (RDP)

> This is a simulated incident from a home SOC lab, written in the format of a real analyst report, for portfolio purposes.

| Field | Value |
|---|---|
| Incident ID | LAB-2026-001 |
| Date/Time detected | 2026-12-19, ~10:58 (lab network time) |
| Reported by | Sushant Joshi (analyst) |
| Affected host | win11-victim (192.168.56.20) |
| Source of activity | 192.168.56.30 (identified attacker host) |
| Severity | High (simulated) — successful unauthorized authentication |
| Status | Resolved (lab exercise) |

## Summary
Wazuh generated a high-severity alert (custom rule 100100, level 12) after detecting a successful RDP logon to account `testuser` on `win11-victim` immediately following a burst of failed logon attempts from the same source IP. The pattern matches a classic brute-force attack: many wrong passwords in rapid succession, followed by one that works.

## Timeline
| Time | Event |
|---|---|
| 10:58:47 | First of a rapid series of failed RDP logon attempts (Event ID 4625) from 192.168.56.30 against account `testuser` |
| 10:58:47–10:58:54 | Wazuh rule 60122 fires repeatedly (single failed logon); rule 60204 fires once the failure count crosses its threshold ("Multiple Windows Logon Failures") |
| 10:58:54 | A logon attempt from the same source succeeds (Event ID 4624, NTLM) — Wazuh rule 92657 fires |
| 10:58:54 | Custom correlation rule 100100 fires: ties the successful logon directly back to the preceding failure spree from the same IP, raising the combined event to level 12 |

## Indicators
- Source IP: `192.168.56.30`
- Target account: `testuser`
- Target host: `win11-victim` / `192.168.56.20`
- Authentication type: NTLM over RDP (port 3389)
- MITRE ATT&CK: **T1110 – Brute Force**

## Detection
Caught by a custom Wazuh rule (`100100`) written for this lab, which correlates two stock rules rather than relying on either alone:
```xml
<rule id="100100" level="12">
  <if_matched_sid>60204</if_matched_sid>
  <if_sid>92657</if_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>Successful Windows logon following multiple logon failures from the same source IP (possible successful brute force)</description>
  <mitre><id>T1110</id></mitre>
</rule>
```
Why correlate instead of alerting on either rule alone: a handful of failed logons happens all the time (typos, expired passwords) and isn't worth paging someone over; a successful logon is normal too. It's the *combination* — many failures immediately followed by a success, from the same IP — that indicates a credential was actually guessed, which is what makes this worth a high-severity alert.

## Impact (simulated)
Attacker (simulated) gained valid RDP access to `win11-victim` using the account `testuser`. In a real environment this would mean full interactive access to that account's session and anything it has permissions to.

## Root Cause
- Account `testuser` was protected only by a weak password (`password123`) that appeared early in a small test wordlist.
- No account lockout policy was enforced during testing (deliberately disabled to let the attack run to completion — see Part 4 notes).

## Response Actions Taken (lab)
1. Identified the source IP and affected account from the Wazuh alert.
2. Reviewed the failed/successful logon pattern in Windows Event Viewer to confirm Wazuh's read of the event was accurate.
3. Documented the detection logic and MITRE mapping for future reference.

## Recommendations
- Enforce a strong password policy and MFA for any RDP-accessible account.
- Re-enable account lockout thresholds in production (disabled here only for the controlled test).
- Keep Network Level Authentication (NLA) enabled — it already blocks a class of unauthenticated brute-force tools.
- Forward Windows Firewall connection logs or deploy a network IDS (Suricata/Zeek) to also catch the recon stage (see Part 5 finding — this lab's Wazuh setup is host-based only and didn't see the port scan that would typically precede an attack like this).

## MITRE ATT&CK Mapping
| Tactic | Technique |
|---|---|
| Credential Access | T1110 – Brute Force |
