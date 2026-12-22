# Monitoring with Zabbix

SentinelDT writes everything to the Windows **Application** log with source **SentinelDT**. The Zabbix agent on the server reads those events and sends them to your Zabbix server.

This guide uses Zabbix 6.0 or newer and Zabbix agent 2 (agent 1 works the same way).

## Event ids
All events are in the **Application** log, source **SentinelDT**.

| Event | Meaning |
|---|---|
| 1001 | IP banned for 24 hours |
| 1002 | IP banned permanently |
| 1003 | IP unbanned |
| 1004 | Installed, or whitelist changed |
| 1005 | **Ransomware detected** |
| 1006 | Geo-block rules updated |
| 1007 | Geo-block not applied or failed |
| 1008 | Defender protection problem |
| 1009 | Defender OK |
| 1010 | SentinelDT error (for example config.json is not valid) |
| 1011 | Self-repair put something back |
| 1012 | Heartbeat, every 5 minutes |
| 1013 | Self-repair failed |
| 1014 | SQL Server service stopped |
| 1015 | Password spray |
| 1016 | Login from a new IP |
| 1017 | Backup or shadow copy deletion command |
| 1018 | Event log cleared, new admin, or Defender turned off |

## 1. Agent: allow active checks
Windows event log items are *active* checks: the agent sends them to the server. In the agent config (`C:\Program Files\Zabbix Agent 2\zabbix_agent2.conf`) make sure:
```
ServerActive=your.zabbix.server
Hostname=exactly-the-host-name-in-zabbix
```
Restart the agent after changing it:
```powershell
Restart-Service 'Zabbix Agent 2'
```

## 2. Items
In Zabbix go to **Data collection > Hosts**, open the server, then **Items > Create item**. Create these four items. For every item:
- **Type:** Zabbix agent (active)
- **Type of information:** Log
- **Update interval:** 1m

| Name | Key |
|---|---|
| SentinelDT critical | `eventlog[Application,,,SentinelDT,"^(1005\|1011\|1013\|1014\|1017\|1018)$",,skip]` |
| SentinelDT bans | `eventlog[Application,,,SentinelDT,"^(1001\|1002\|1015)$",,skip]` |
| SentinelDT warnings | `eventlog[Application,,,SentinelDT,"^(1007\|1008\|1010\|1016)$",,skip]` |
| SentinelDT heartbeat | `eventlog[Application,,,SentinelDT,"^1012$",,skip]` |

The fourth parameter is the event source, the fifth is a regular expression for the event id, and `skip` means old events are not sent when the item is first created.

## 3. Triggers
Go to **Triggers > Create trigger**. Replace `SERVER` with the host name in Zabbix.

| Name | Severity | Expression |
|---|---|---|
| SentinelDT: ransomware, self-repair or cover-up alert on {HOST.NAME} | Disaster | `count(/SERVER/eventlog[Application,,,SentinelDT,"^(1005\|1011\|1013\|1014\|1017\|1018)$",,skip],10m)>0` |
| SentinelDT: password spray or permanent ban on {HOST.NAME} | Warning | `count(/SERVER/eventlog[Application,,,SentinelDT,"^(1001\|1002\|1015)$",,skip],10m)>=5` |
| SentinelDT: warning on {HOST.NAME} | Average | `count(/SERVER/eventlog[Application,,,SentinelDT,"^(1007\|1008\|1010\|1016)$",,skip],10m)>0` |
| SentinelDT: not running on {HOST.NAME} | High | `nodata(/SERVER/eventlog[Application,,,SentinelDT,"^1012$",,skip],15m)=1` |

- For the alert triggers, set **OK event generation** to *Recovery expression* or tick **Allow manual close**, so you can close them once you have checked the server.
- The "not running" trigger fires when the heartbeat (event 1012, every 5 minutes) stops for 15 minutes: SentinelDT was stopped, removed or the server is down.
- Tune the ban trigger to taste. A few bans a day is normal on a server with RDP open to the internet.

To see the event text (IP, user, what was done), open **Monitoring > Latest data** and click **History** on the item.

## 4. Test it
On the server, in PowerShell as Administrator:
```powershell
Write-EventLog -LogName Application -Source SentinelDT -EventId 1005 -EntryType Error -Message 'TEST ransomware alert, ignore'
```
The critical trigger should fire within about two minutes. Close it by hand afterwards.

## Using a template for many servers
Create the same items and triggers in a template (**Data collection > Templates**) instead of on one host. In the trigger expressions, use the template's name in place of `SERVER`. Then link the template to every server that runs SentinelDT.

## PRTG and other tools
Any tool that reads the Windows event log works. In PRTG, add an **Event Log (Windows API)** sensor on the Application log, filter on source `SentinelDT`, and filter on the event ids above.
