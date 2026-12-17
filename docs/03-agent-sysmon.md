# Part 3: Windows agent and Sysmon

## Goal
Monitor the Windows 11 endpoint with the Wazuh agent and add Sysmon, which records detailed process and network activity that the default Windows logs do not show.

## Steps
1. Temporarily enabled the NAT adapter on the Windows VM so the installer could be downloaded.
2. Opened the dashboard in Edge inside the Windows VM (copy and paste between the host and the VM was not available), chose Deploy new agent > Windows, set the server address to `192.168.56.10` and the agent name to `win11-victim`.
3. Ran the generated command in an administrator PowerShell and started the service with `NET START Wazuh`.
4. The agent appeared as Active in the dashboard.
5. Installed Sysmon with the community configuration by SwiftOnSecurity ([sysmon-config on GitHub](https://github.com/SwiftOnSecurity/sysmon-config)):
   ```
   .\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
   ```
6. Told the agent to collect the Sysmon event channel by adding the block in [`configs/ossec-sysmon-snippet.xml`](../configs/ossec-sysmon-snippet.xml) to the agent's `ossec.conf`, then restarted it with `Restart-Service -Name wazuh`.
7. Disabled the NAT adapter again after installation.

## Evidence
![Agent active in the dashboard](../images/03-agent-active.png)
![Sysmon service running](../images/03-sysmon-service.png)
![Sysmon events in the dashboard](../images/03-sysmon-events.png)

## Finding: rule 61618 fires repeatedly
After Sysmon was running, the dashboard showed 47 events in 24 hours from `win11-victim`. Wazuh rule 61618 ("Sysmon - Suspicious Process - svchost.exe", level 12) repeated about every 15 minutes, which suggests a scheduled task rather than an attacker.

Details of one event:
- Parent process (`data.win.eventdata.parentImage`): TODO
- Command line (`data.win.eventdata.commandLine`): TODO
- Conclusion: TODO (for example, normal Windows behaviour, so this alert is background noise to filter out when analysing the attacks in the next parts)

Note: the dashboard shows times in the browser's time zone. All times in the incident reports use one time zone, stated in each report.

## Result
The agent is active and Sysmon events from `win11-victim` appear in the dashboard, so the lab is ready for the attack simulations.
