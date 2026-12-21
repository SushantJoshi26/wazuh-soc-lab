# Part 4: Brute-force attack and detection

## Goal
Attack the Windows endpoint's RDP service from Kali with a password list and confirm Wazuh detects it.

## Setup
- Created a local test account on the Windows VM: `testuser` / `password123`
- Added it to the Remote Desktop Users group and enabled RDP
- Confirmed with `nmap -p 3389 192.168.56.20` that the port was reachable from Kali

## Attack
```bash
hydra -l testuser -P ./wordlist.txt rdp://192.168.56.20 -t 1 -W 2
```
Result: `host: 192.168.56.20   login: testuser   password: password123` — Hydra found the password.

## Problems along the way
Getting here wasn't a single clean run. Three separate issues showed up, each worth noting because they're realistic:

1. **NLA blocked the first attempts entirely.** Windows 11 requires Network Level Authentication for RDP by default, and Hydra's RDP module (built on FreeRDP) doesn't negotiate it. Every attempt failed with a generic connection error until NLA was disabled on the VM (lab-only setting, never do this on a real machine):
   ```powershell
   Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name "UserAuthentication" -Value 0
   ```

2. **The account locked itself out.** After a few failed Hydra runs, further attempts returned `ERRCONNECT_ACCOUNT_LOCKED_OUT`. Confirmed with `xfreerdp` directly, which gave a clear error message Hydra didn't surface well. Windows' default account lockout policy had locked `testuser` after repeated bad passwords — which is itself a working defensive control, not a bug. Unlocked the account and set `net accounts /lockoutthreshold:0` so a full wordlist run could complete without tripping it again.

3. **Hydra's RDP module is explicitly marked experimental** in its own output, and is noticeably less stable than its SSH or FTP modules. Worth keeping in mind if reusing this attack against a different target.

## Evidence
- ![account created, added to Remote Desktop Users, firewall rules enabled] (../images/04-testuser-setup.png)
- `images/04-hydra-success.png` — Hydra finding the password
- `images/04-eventid-4625.png` / `images/04-eventid-4624.png` — the failed and successful logons in Windows Event Viewer, filtered by `TargetUserName: testuser`

## Detection in Wazuh
Wazuh's default ruleset already catches this without any custom rule:

| Rule | Level | What it means |
|---|---|---|
| 60122 | 5 | A single failed logon (4625) |
| **60204** | **10** | "Multiple Windows Logon Failures" — several 60122s from the same `ipAddress` within a short window. MITRE ATT&CK T1110 (Brute Force). |
| 92657 | 6 | A successful remote logon (4624), NTLM auth, tagged with the username |

The level jump from 5 to 10 on rule 60204 is the SIEM doing its job: individually, failed logons are low-signal noise; clustered by source IP, they're a clear brute-force indicator.

## Result
The attack succeeded and Wazuh's built-in correlation (60204) flagged it correctly. The gap — a successful logon *after* a failure burst isn't itself flagged as suspicious by the stock ruleset — is what Part 6's custom rule addresses.
