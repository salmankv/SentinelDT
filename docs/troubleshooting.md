# Troubleshooting

Start with these two, in PowerShell as Administrator:
```powershell
C:\SentinelDT\sentineldt.ps1 -Status
Get-Content C:\SentinelDT\ban.log -Tail 50
```
`-Status` shows what is on, the bans and the last 10 log lines. `ban.log` has everything SentinelDT did.

## Install

**"running scripts is disabled on this system" or "is not digitally signed"**
Run `Unblock-File .\sentineldt.ps1`, then install with:
```powershell
powershell -ExecutionPolicy Bypass -File .\sentineldt.ps1 -Install
```

**"Run PowerShell as Administrator."**
Close PowerShell, right-click it and choose **Run as administrator**.

**"Invoke-WebRequest: The request was aborted: Could not create SSL/TLS secure channel."**
Run `[Net.ServicePointManager]::SecurityProtocol = 'Tls12'` first, in the same window.

## Bans

**I banned myself.**
From another IP, or the hosting provider's console:
```powershell
C:\SentinelDT\sentineldt.ps1 -Unban YOUR.IP
C:\SentinelDT\sentineldt.ps1 -Whitelist YOUR.IP
```

**Attacks are not being banned.**
- Check `Login bans : ON` in `-Status`.
- Failed logins from LAN addresses are not banned unless `LoginBan.IncludePrivateIps` is `true`.
- Whitelisted IPs are never banned.
- If RDP failures show no IP, check that the RDP operational log is on: `wevtutil gl Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` should say `enabled: true`. Running `-Install` again turns it on.
- SQL Server only logs failed logins if **Login auditing** is set to *Failed logins only* or *Both* (SQL Server Management Studio, server properties, **Security**).

**A whole office was banned.**
Many users behind one public IP mistyped passwords. Whitelist the office IP, then unban it.

## Geo-blocking

**`-Status` says "Geo-block NOT applied".**
It would have blocked someone connected right now. Whitelist that IP (the event and the status show it) and run `-GeoUpdate`.

**"Could not download the DB-IP country database".**
The server cannot reach `download.db-ip.com`. Allow it through your proxy or firewall, or use `Source = File` with a file you copy in.

**I'm locked out by geo-blocking.**
Use the provider's console and run `C:\SentinelDT\sentineldt.ps1 -Whitelist YOUR.IP` and `-GeoUpdate`, or set `GeoBlock.Enabled` to `false`.

## Ransomware guard

**`Ransomware: ON` but the guard shows "task missing" or "Ready" instead of "Running".**
Run `-Install` again. Check `ban.log` for lines starting with `GUARD-ERROR`.

**"no folders to watch".**
The server has no shared folders and no SQL Server folders were found. List the folders in `RansomwareGuard.Folders`.

**False alarms.**
See the table in [ransomware-guard.md](ransomware-guard.md#false-alarms). Use `AlertOnly` while you tune.

**An account was disabled by the guard.**
Make sure the PC behind it is clean first. Then `Enable-LocalUser -Name user` or, for a domain account, `Enable-ADAccount -Identity user`, and `-Unban` the IP.

## Settings

**Event 1010 "config.json is not valid".**
There is a typing mistake in `config.json`, usually a missing comma or quote. SentinelDT keeps using the last good settings until you fix it. Paste the file into any JSON checker to find the line, or compare with [config.sample.json](../config.sample.json).

**My changes to the script disappear.**
That is the self-repair. Edit a copy and run that copy with `-Install`.

## Self-repair

**Event 1011 "self-repair put back ...".**
Something deleted or changed SentinelDT's files or tasks. If it was not you, find out who: check the Security log around that time.

**Event 1013 "self-repair FAILED".**
Both the installed script and its protected copy are missing or changed. Run `-Install` again from a clean download.

## Removing it

```powershell
C:\SentinelDT\sentineldt.ps1 -Uninstall
Remove-Item C:\SentinelDT -Recurse -Force    # only if you also want to delete settings and logs
```

## Still stuck?
Open an issue on GitHub with the output of `-Status` and the last 50 lines of `ban.log`. Remove your IPs and user names first if you prefer.
