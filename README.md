# wazuh-soc-lab
Home SOC lab: Wazuh SIEM with a Windows 11 endpoint (Sysmon) and a Kali attacker, with detections, a custom rule and incident reports


## Lab Architecture

Three VirtualBox VMs on one isolated host-only network. Kali attacks the Windows endpoint, the Wazuh agent ships its logs to the Wazuh server, and the analyst reads the alerts on the dashboard.

```mermaid
flowchart LR
    subgraph LAB["Isolated host-only network 192.168.56.0/24 (no gateway, DHCP off)"]
        direction LR
        KALI["<b>soc-attacker</b><br/>Kali Linux<br/>192.168.56.30"]
        WIN["<b>win11-victim</b><br/>Windows 11<br/>Wazuh agent + Sysmon<br/>192.168.56.20"]
        WZ["<b>Wazuh server</b><br/>Ubuntu Server<br/>manager, indexer, dashboard<br/>192.168.56.10"]
    end

    KALI -->|"1. attacks (Hydra, Nmap)"| WIN
    WIN -->|"2. logs and events (TCP 1514)"| WZ
    KALI -.->|"3. analyst views alerts (HTTPS 443)"| WZ
```

## Address Plan

| Machine | Role | OS | Hostname | Lab IP | RAM / vCPU |
|---|---|---|---|---|---|
| Wazuh server | SIEM | Ubuntu Server | `wazuh-sever` | `192.168.56.10/24` | 8 GB / 4 |
| Windows endpoint | Monitored victim | Windows 11 | `win11-victim` | `192.168.56.20/24` | 6 GB / 2 |
| Kali attacker | Attack and analysis | Kali Linux | `soc-attacker` | `192.168.56.30/24` | 4 GB / 2 |

## Network Settings

| Setting | Value |
|---|---|
| Network type | VirtualBox host-only (isolated, no internet route) |
| Subnet / mask | `192.168.56.0/24` / `255.255.255.0` |
| Usable range | `192.168.56.1` to `192.168.56.254` |
| Broadcast | `192.168.56.255` |
| Default gateway | none |
| DHCP | disabled (static IPs only) |
| VirtualBox host adapter | `192.168.56.1` |

## Software

| Component | Version / tool |
|---|---|
| SIEM | Wazuh 4.14.11 |
| Endpoint telemetry | Wazuh agent, Sysmon with a community configuration |
| Attack tools | Nmap, Hydra |
| Traffic analysis | Wireshark |

## Isolation

- Each VM has a NAT adapter for package installation only. It is disabled on the Windows and Kali VMs after setup, so the attack machines have no internet access.
- Attacks target individual hosts (for example `192.168.56.20`), never the whole subnet, so the VirtualBox host at `192.168.56.1` is excluded.
