# Part 8 — Automated Response, Threat Hunting & IAM Analysis

Three additions on top of the detection work in Parts 4–7: making Wazuh actually *do* something when it alerts, manually checking for anything the rules might have missed, and tying the incident back to identity/access controls.

---

## 8.1 Automated Response (Active Response)

**Why:** An alert that just sits in a dashboard isn't enough in a real SOC — the goal is to shrink the time between detection and containment. Wazuh supports "active response": a script the agent runs automatically when a chosen rule fires.

### First attempt: `route-null` (built-in script)

**Config added to `/var/ossec/etc/ossec.conf` on the manager:**
```xml
<active-response>
  <command>win_route-null</command>
  <location>local</location>
  <rules_id>100100</rules_id>
  <timeout>600</timeout>
</active-response>
```
`win_route-null` is a script shipped with the Windows agent that adds a null route for the attacker's IP, intended to black-hole outbound traffic to it.

**Verification — not just assuming it worked:**
- `route print` on Windows confirmed the null route was added (`192.168.56.30` → via `127.0.0.1`)
- `ping 192.168.56.30` from Windows failed completely ("General failure", 100% loss) — confirming outbound traffic to that IP *was* being blocked
- **But** re-running the RDP connection from Kali still succeeded, reaching a normal Windows session dialog

**Finding:** `route-null` blocks traffic the *victim* machine tries to send out — it's designed for stopping a compromised host from phoning home to a C2 server. It isn't built to stop an *inbound* connection like an attacker RDP'ing in, since the attacker initiates the session and the block doesn't intercept incoming connection acceptance. Confirmed with both a positive test (ping, blocked) and a negative one (RDP, not blocked) rather than relying on one result.

**EVIDENCE:**
![Active response configuration added to ossec.conf (route-null)](../images/08-route-null-config.png)
![active-responses.log showing route-null firing](../images/08-route-null-log.png)
![route print showing the null route entry](../images/08-route-print.png)
![Ping failing — confirms the route is blocking outbound traffic](../images/08-route-null-ping-blocked.png)
![RDP still connecting despite the block — the actual finding](../images/08-route-null-rdp-still-connects.png)

### Fix: a custom Windows Firewall block script

Replaced the active-response command with a custom PowerShell script that adds a proper **inbound firewall block rule** for the attacker's IP, since firewall rules filter at the connection-acceptance stage rather than the outbound routing stage:

```powershell
$json = [Console]::In.ReadLine() | ConvertFrom-Json
$srcip = $json.parameters.alert.data.win.eventdata.ipAddress
$ruleName = "WazuhAR_Block_$srcip"

if ($json.command -eq "add") {
    netsh advfirewall firewall add rule name="$ruleName" dir=in action=block remoteip=$srcip
} elseif ($json.command -eq "delete") {
    netsh advfirewall firewall delete rule name="$ruleName"
}
```
Saved as `block-ip.ps1` in the agent's `active-response\bin` folder, with a small `.cmd` wrapper (`block-ip.cmd`) since Wazuh expects a single executable to call. `ossec.conf` updated to point `rules_id 100100` at this new command instead.

**Re-tested the same way:** re-ran the brute force, let the alert fire, then attempted RDP again. This time `xfreerdp` failed outright with `ERRCONNECT_CONNECT_FAILED` — the connection never completed, confirming the fix actually works where the first attempt didn't.

**EVIDENCE:**
![Creating block-ip.ps1 and block-ip.cmd via elevated PowerShell](../images/08-firewall-script-setup.png)
![Updated active-response block in ossec.conf pointing at win_block_ip](../images/08-active-response-config.png)
![Attack re-run to trigger the new response](../images/08-attack-rerun.png)
![RDP connection now failing outright — the fix confirmed working](../images/08-firewall-block-test.png)

---

## 8.2 Threat Hunting Note

**Why:** An alert tells you what it was built to catch — it doesn't tell you what else might have happened in the same window. A real analyst checks around the edges of an alert, not just the alert itself.

**What was hunted:** whether any account other than `testuser` had a successful logon on `win11-victim` during the attack window, which would suggest a second compromised account or lateral movement.

**Query:**
```
rule.id: 92657 AND agent.name: win11-victim
```

**Result:** 3 hits total, spanning both attack runs (initial test and the firewall-fix re-test) — all three for account `testuser`, all from source IP `192.168.56.30`, all Event ID 4624. No other account or source IP appears. This rules out a second compromised account or lateral movement within the tested window; the incident stayed contained to the one account it targeted.

**EVIDENCE:** `08-threat-hunt-query.png`

---

## 8.3 IAM Considerations

This incident is a SOC detection story, but it's also an access-control failure story — worth calling out explicitly since identity controls, not just monitoring, are what actually prevent this class of attack:

- **No MFA** — the entire attack worked because a password alone was sufficient for RDP access. Multi-factor authentication would have stopped it even after the password was guessed.
- **No account lockout in effect** — (disabled here deliberately, for the test) in production this is a basic control that caps how many guesses an attacker gets.
- **Standing RDP access instead of just-in-time access** — `testuser` had permanent Remote Desktop rights. A PAM/JIT approach (access granted only for a defined window, on request) shrinks the attack surface to begin with.
- **No conditional access / risk-based sign-in policy** — a real identity provider (Entra ID, Okta, etc.) can flag or block a login after N failures from one source, or an unfamiliar IP/location, before it ever reaches the endpoint.
- **Weak password policy** — `password123` passed whatever policy was in effect; a real org would reject it outright.

The detection (Wazuh) answered "did this happen and how do we know." The automated response (8.1) answered "how do we contain it once we know" — and showed that the first containment attempt needed to be verified, not trusted blindly. These IAM controls are what would answer "how do we stop it from being possible at all," which is the identity side of the same incident.
