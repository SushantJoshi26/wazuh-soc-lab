# Part 1: Isolated lab network

## Goal
Connect three virtual machines (Wazuh server, Windows 11 endpoint, Kali attacker) on one isolated network with fixed addresses, so that later attack traffic stays inside the lab.

## Address plan

| Machine | Role | Lab IP |
|---|---|---|
| Wazuh server (Ubuntu Server) | SIEM | `192.168.56.10/24` |
| win11-victim (Windows 11) | Monitored endpoint | `192.168.56.20/24` |
| soc-attacker (Kali Linux) | Attacker | `192.168.56.30/24` |

Network: VirtualBox host-only, `192.168.56.0/24`, no default gateway, VirtualBox DHCP server disabled.

## Steps
1. Use the VirtualBox host-only network `192.168.56.0/24` (File > Tools > Network Manager) and disable its DHCP server.
2. On each VM set Adapter 1 to NAT (package installs only) and Adapter 2 to the host-only network.
3. Ubuntu: set a static address on the second interface with netplan (see [`configs/netplan-wazuh-server.yaml`](../configs/netplan-wazuh-server.yaml)), then run `sudo netplan apply`.
4. Kali: create a profile for the NAT interface and set a static address on the host-only interface:
   ```
   sudo nmcli con mod "Wired connection 1" ipv4.method manual ipv4.addresses 192.168.56.30/24 ipv4.never-default yes
   sudo nmcli con up "Wired connection 1"
   ```
5. Windows: set IPv4 manually to `192.168.56.20`, prefix length 24, no gateway. Allow ping in an administrator PowerShell:
   ```
   New-NetFirewallRule -DisplayName "Allow ICMPv4" -Protocol ICMPv4 -IcmpType 8 -Direction Inbound -Action Allow
   ```
6. Ping between all machines and check the ARP table on Kali with `ip neigh`.
7. After setup, disable the NAT adapter on the Windows and Kali VMs so the attack machines have no internet access.

## Evidence
![IP configuration on Kali](../images/01-ip-kali.png)
![IP configuration on Ubuntu](../images/01-ip-ubuntu.png)
![IP configuration on Windows](../images/01-ip-windows.png)
![Ping tests](../images/02-ping-matrix.png)
![ARP table on Kali](../images/02-arp-table.png)

## Problems and fixes
- **Kali had no profile for its NAT interface.** `nmcli con show` listed only the host-only connection, so the NAT interface (`eth0`) had no address. I created a connection profile for it.
- **Kali's host-only interface got a DHCP address first.** It received `192.168.56.102` from VirtualBox's DHCP server before the static address was set. I set the static address and disabled the DHCP server on the host-only network.
- **Windows blocks ping by default.** The first attempt with `netsh` failed with an "essential parameter" error, so I created the firewall rule with PowerShell instead.

## Result
All three machines can reach each other over the host-only network.
