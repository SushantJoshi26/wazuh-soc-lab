# Part 4 — RDP Brute Force Attack & Detection

## Goal
Simulate a real brute-force login attempt against the Windows endpoint from the Kali attacker box, and confirm Wazuh detects it — both the failed attempts and the eventual successful login.

## Setup
A dedicated low-privilege test account was created on the Windows VM so the attack wouldn't touch a real admin account, and RDP access was opened for it.

```powershell
New-LocalUser -Name "testuser" -Password (ConvertTo-SecureString "password123" -AsPlainText -Force) -PasswordNeverExpires
Add-LocalGroupMember -Group "Remote Desktop Users" -Member "testuser"
Get-NetFirewallRule -DisplayGroup "Remote Desktop" | Select DisplayName, Enabled
```

`New-LocalUser` creates the account, `Add-LocalGroupMember` gives it RDP rights, and the firewall check confirms the Remote Desktop inbound rules are already enabled.

**Evidence:** `04-testuser-setup.png`

## Attack
From Kali, Hydra was pointed at the RDP service with a small wordlist containing the real password among decoys.

```bash
hydra -l testuser -P ./wordlist.txt rdp://192.168.56.20
```

Hydra tries each password in the list against the RDP login until one works, logging every attempt.

**Evidence:** `04-hydra-success.png`

## Problems along the way
- **NLA blocking every connection** — Hydra's RDP module (FreeRDP-based) couldn't even open a session while Network Level Authentication was on. NLA requires auth before the desktop session starts, which the module doesn't support. Fixed by disabling NLA on the Windows VM for the lab.
- **Account lockout mid-attack** — after NLA was disabled, attempts started failing with `ACCOUNT_LOCKED_OUT`. Windows' default lockout policy locked the test account after a few failed logons, which would have stopped the brute force early. Diagnosed using a manual `xfreerdp` connection (its errors are clearer than Hydra's), then fixed by unlocking the account and setting `net accounts /lockoutthreshold:0` so the attack could run to completion.
- **Hydra's RDP module is explicitly marked experimental** by its own authors — a few connection errors during the run are expected noise, not a sign the attack failed.

## Detection
Wazuh picked this up as three separate things, not one:

| Rule ID | Description | Level | What it means |
|---|---|---|---|
| 60122 | Logon Failure - Unknown user or bad password | 5 | One failed login (Event ID 4625) |
| 60204 | Multiple Windows Logon Failures | 10 | Correlation rule — many 60122s from the same IP in a short window = brute force pattern |
| 92657 | Successful Remote Logon Detected (NTLM) | 6 | The login that finally succeeds (Event ID 4624) |

This is also the foundation for the custom rule in Part 6, which ties the successful logon (92657) back to the preceding failure spree (60204) into a single higher-severity alert.

**Evidence:**
![testuser created and RDP enabled](../images/04-testuser-setup.png)
![Hydra finding the password](../images/04-hydra-success.png)
![Failed logons (Event ID 4625) in Windows Event Viewer](../images/04-eventid-4625.png)
![Successful logon (Event ID 4624) in Windows Event Viewer](../images/04-eventid-4624.png)
![Wazuh flagging the repeated failures — rules 60204 and 60122](../images/04-wazuh-bruteforce-alerts.png)
![Wazuh's level 10 correlation alert for the brute force pattern](../images/04-wazuh-level10-bruteforce.png)
![Wazuh flagging the successful logon that followed — rule 92657](../images/04-wazuh-4624-success.png)

## Result
The attack path was fully visible end-to-end: attacker tool output on Kali, raw logon events on Windows, and matching alerts in Wazuh — including the correlation rule (60204) that specifically flags "many failures in a row," which is the actual brute-force signal, not just a single failed login.
