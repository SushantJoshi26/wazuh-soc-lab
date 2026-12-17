# Part 2: Wazuh server installation

## Goal
Install the Wazuh manager, indexer and dashboard on the Ubuntu VM and log in to the dashboard.

## Environment
- Ubuntu Server 26.04.1 LTS, 8 GB RAM, 4 vCPUs, 40 GB disk
- Wazuh 4.14.11, installed with the all-in-one installation assistant

## Steps
1. Connected to the VM over SSH from a terminal (the Ubuntu Server console does not support copy and paste).
2. Downloaded and ran the installation assistant:
   ```
   curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
   ```
3. The assistant installed the indexer, the manager and the dashboard, then printed the admin credentials (not stored in this repository).
4. Opened `https://192.168.56.10` and logged in as `admin`.
5. The dashboard first showed "No API available to connect" because the manager was still starting. Refreshing the API check after a short wait fixed it.

## Evidence
![Wazuh services running](../images/03-wazuh-status.png)

## Problems and fixes: disk full

**Symptom.** After a reboot the console showed `systemd-journald: Failed to create new system journal: No space left on device`.

**Diagnosis.**
- `df -h /` showed the 38 GB root filesystem at 100% (`df -i /` showed inodes were not the problem).
- `du` showed `/var/ossec` using about 30 GB, mostly `/var/ossec/queue/vd` (14 GB) and `/var/ossec/queue/vd_updater` (15 GB). These belong to Wazuh's vulnerability detection module, which downloads and stores a large vulnerability database.

**Decision.** This lab focuses on attack detection (brute force, port scan, custom rules), not on CVE scanning. I disabled the vulnerability detection module instead of enlarging the disk. It can be re-enabled later on a larger disk.

**Fix.**
1. Stopped the manager: `sudo systemctl stop wazuh-manager`
2. Set `<enabled>no</enabled>` in the `<vulnerability-detection>` block of `/var/ossec/etc/ossec.conf` (see [`configs/ossec-vulnerability-detection-disabled.xml`](../configs/ossec-vulnerability-detection-disabled.xml))
3. Deleted the contents of `/var/ossec/queue/vd/` and `/var/ossec/queue/vd_updater/`
4. Started the manager and restarted the indexer

**Evidence.**
![Disk full before the fix](../images/03-disk-full-before.png)
![Disk usage by directory](../images/03-disk-usage-du.png)
![Disk after the fix](../images/03-disk-full-after.png)

**Lesson.** The Wazuh quickstart recommends far more disk (120 GB for 90 days of data) than a small lab VM has by default. Check the current hardware requirements before sizing the VM.

## Result
The Wazuh manager and indexer are running and the dashboard is reachable at `https://192.168.56.10`.
