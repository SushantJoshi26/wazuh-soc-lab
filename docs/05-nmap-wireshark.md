# Part 5 — Nmap Recon + Wireshark Capture

## Goal
See what network reconnaissance looks like from both sides: the attacker's tool output, the raw packets on the wire, and — the real point — whether a host-based SIEM agent notices it at all.

## Steps

**1. Start a packet capture on Kali** before scanning, filtered to the target.

**2. Run the scan:**
```bash
nmap -sS -sV -T4 192.168.56.20
```
- `-sS` — SYN scan: sends a SYN and never completes the handshake, so it's quieter and faster than a full connection
- `-sV` — probes whatever responds to guess the service/version
- `-T4` — faster timing (this is a lab, not a stealth op)

Result: `3389/tcp open ms-wbt-server (Microsoft Terminal Services)`, all other 999 ports filtered — consistent with Part 4, where RDP was the attack target.

**EVIDENCE:**
![Nmap scan showing RDP (3389) open](../images/05-nmap-scan.png)

**3. Inspect the capture in Wireshark**, filtered on `ip.addr == 192.168.56.20`. The signature is obvious once you see it: one SYN per destination port, each met by either a RST (closed/filtered) or a SYN-ACK (open, like 3389) — a real connection does a full handshake and exchanges data, a scan just knocks on every door and moves on.

**EVIDENCE:**
![Wireshark showing the SYN scan pattern](../images/05-wireshark-capture.png)

**4. Check Wazuh** for the same time window on the Windows agent. Result: no alert tied to the scan itself — the events present in that window are unrelated Windows background noise (service/registry changes), not anything triggered by the port probes.

**EVIDENCE:**
![Wazuh events for the scan window — no scan-related alert](../images/05-wazuh-no-alert.png)

## Finding
Wazuh here is a **host-based** agent — it only sees what Windows itself logs (logons, process creation, etc. via the event log and Sysmon). A SYN scan never completes a TCP handshake and triggers no Windows security event, so it's invisible to this setup entirely. Detecting a port scan would need a **network-based** sensor — Suricata or Zeek watching the wire, or at minimum Windows Firewall connection logging forwarded into Wazuh.

This isn't a failure of the lab — it's a legitimate, demonstrable gap between host-based and network-based detection, worth stating plainly in the writeup.

## Result
Recon was performed, captured at the packet level, and cross-checked against the SIEM: confirmed that network scanning activity does not generate alerts in a host-agent-only Wazuh deployment, and documented what additional tooling would close that gap.
