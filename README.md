# SentinelDT

**Free, open-source protection for Windows Server against brute-force logins and ransomware.**

One PowerShell script. No agent, no cloud, no extra software. It sends nothing anywhere.

## Install

Open **PowerShell as Administrator** and paste:

```powershell
git clone https://github.com/salmankv/SentinelDT.git C:\SentinelDT-setup
powershell -ExecutionPolicy Bypass -File C:\SentinelDT-setup\sentineldt.ps1 -Install
```

Done. SentinelDT is now protecting your server.

Add your own IP so you can never lock yourself out:

```powershell
C:\SentinelDT\sentineldt.ps1 -Whitelist YOUR.IP.ADDRESS
```

No git on the server? [Other ways to install](docs/install.md).

## What it does

- **Brute-Force Lockout:** 3 wrong passwords in 10 minutes and the IP is banned for 24 hours. The third ban is forever. Covers RDP, Windows and SQL Server.
- **Password Spray Defense:** one user name tried from many IPs? Every one of those IPs is banned.
- **Login Radar:** tells you when someone logs in over RDP from an IP never seen before.
- **Geo-Fence:** allow or block whole countries. *(off until you turn it on)*
- **Ransomware Shield:** bait files and file-change detection catch encryption in seconds, then block the attacker. *(off until you turn it on)*
- **Backup Lock:** stops anyone who tries to delete your shadow copies or backups.
- **Tamper Alerts:** warns when event logs are cleared, a new admin appears or Defender is switched off.
- **Self-Healing:** if someone deletes or edits SentinelDT, it puts itself back.
- **Monitoring Ready:** every action goes to the Windows event log, ready for Zabbix, PRTG or any monitoring tool.

## Everyday commands

| Command | What it does |
|---|---|
| `C:\SentinelDT\sentineldt.ps1 -Status` | See bans and what is on |
| `C:\SentinelDT\sentineldt.ps1 -Unban 1.2.3.4` | Remove a ban |
| `C:\SentinelDT\sentineldt.ps1 -Whitelist 1.2.3.4` | Never ban this IP |
| `C:\SentinelDT\sentineldt.ps1 -Uninstall` | Remove SentinelDT |

## Settings

Everything is in `C:\SentinelDT\config.json`. Change a value in Notepad, save, and it applies within 5 minutes. [All settings](docs/configuration.md)

## Turn on Ransomware Shield

In `config.json`, under `RansomwareGuard`, set:

```json
"Enabled": true,
"AlertOnly": true
```

It only warns for now, so you can see it work. After a week, set `"AlertOnly": false` and it blocks attackers. [How it works](docs/ransomware-guard.md)

## Turn on Geo-Fence

Whitelist your own IP first (see Install). Then in `config.json`, under `GeoBlock`, set:

```json
"Enabled": true,
"Mode": "AllowList",
"Countries": ["SA", "AE"]
```

`AllowList` blocks every country except the ones listed. `BlockList` blocks only the ones listed. It never cuts off an admin who is connected at that moment. [How it works](docs/geo-blocking.md)

## Monitoring

SentinelDT writes to the Windows **Application** log, source **SentinelDT**. Watch event **1005** (ransomware) and alert when event **1012** (heartbeat) stops. [All events and Zabbix setup](docs/zabbix.md)

## Update

```powershell
git -C C:\SentinelDT-setup pull
powershell -ExecutionPolicy Bypass -File C:\SentinelDT-setup\sentineldt.ps1 -Install
```

Your settings and bans are kept.

## Help

[Troubleshooting](docs/troubleshooting.md) · [Report a security problem](SECURITY.md)

## Licence

MIT. Free for personal and commercial use. Country data by [DB-IP.com](https://db-ip.com) (CC BY 4.0).
