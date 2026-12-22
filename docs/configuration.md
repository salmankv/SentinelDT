# Settings (config.json)

All settings live in `C:\SentinelDT\config.json`. The installer creates it with the defaults shown in [config.sample.json](../config.sample.json).

**How to change a setting**
1. Open `C:\SentinelDT\config.json` in Notepad (as Administrator).
2. Change the value and save.
3. Changes apply within 5 minutes. Check with `C:\SentinelDT\sentineldt.ps1 -Status`.

**Rules for editing**
- `true` and `false` have no quotes. Numbers have no quotes. Text has quotes.
- Lists use square brackets: `["SA", "AE"]`, or `[]` for empty.
- Backslashes in paths are doubled: `"D:\\Backups"`.
- Lines that start with `_` (like `_help`) are notes. They are rewritten on every install, so do not put settings there.
- If you make a typing mistake, SentinelDT keeps using the last good settings, writes event 1010 and shows the error in `-Status`.

## Whitelist
| Setting | Default | Meaning |
|---|---|---|
| `Whitelist` | `[]` | IPs or ranges that are never banned for failed logins and never geo-blocked, like `["203.0.113.10", "198.51.100.0/24"]`. Easier with `-Whitelist` and `-RemoveWhitelist`. |

The ransomware guard still blocks whitelisted IPs unless you set `RansomwareGuard.WhitelistExempt` to `true`, because a whitelisted office PC can still be infected.

## LoginBan: failed login bans
| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Turn login bans on or off. |
| `Threshold` | `3` | Failed logins from one IP that cause a ban. |
| `WindowMinutes` | `10` | Within how many minutes. |
| `BanHours` | `24` | How long a ban lasts. |
| `PermanentAfterBans` | `3` | The ban number that becomes permanent. |
| `WatchWindowsLogons` | `true` | Windows and RDP logons (event 4625). |
| `WatchRdp` | `true` | RDP connection failures that Windows logs without an IP in 4625 (event 140). |
| `WatchSqlServer` | `true` | SQL Server logins (event 18456). |
| `IncludePrivateIps` | `false` | Also ban LAN addresses (10.x, 172.16-31.x, 192.168.x). |
| `SprayDetect` | `true` | Look for one user name failing from many IPs. |
| `SprayDistinctIps` | `5` | How many different IPs count as a spray. |
| `SprayWindowMinutes` | `60` | Within how many minutes. |
| `SprayBanIps` | `true` | Ban every IP in the spray (event 1015 either way). |
| `WatchFtp` | `false` | IIS FTP failed logins (from the FTP logs). |
| `WatchIisBasicAuth` | `false` | IIS website basic-auth failures (HTTP 401). |
| `IisLogFolder` | `C:\inetpub\logs\LogFiles` | Where IIS writes its logs. |
| `WatchMySql` | `false` | MySQL failed logins. MySQL needs `log_error_verbosity=3`. |
| `MySqlErrorLog` | `""` | Full path of the MySQL error log. |
| `WatchWinRm` | `false` | PowerShell remoting (WinRM) failed logins. |

## LoginAlert: login from a new IP
| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Event 1016 when a user logs in from an IP they have not used in `LearnDays` days. |
| `LogonTypes` | `[10]` | 10 = RDP. Add 3 for network logons if you want them too. |
| `IncludePrivateIps` | `false` | Also alert for LAN addresses. |
| `LearnDays` | `30` | How long an IP stays "known". |

The first run only learns which IPs each user uses; it does not alert.

## GeoBlock: countries
| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turn geo-blocking on or off. |
| `Mode` | `AllowList` | `AllowList` = block every country except `Countries`. `BlockList` = block only `Countries`. |
| `Countries` | `["SA"]` | Two-letter country codes. |
| `Ports` | `[]` | Empty = all ports. Or only some, like `[3389, 1433]` or `["8000-8100"]`. |
| `IncludeIPv6` | `true` | Also block IPv6 ranges. |
| `Source` | `DbIpLite` | `DbIpLite` (free, automatic), `MaxMind` (needs a free key) or `File` (your own file). |
| `MaxMindLicenseKey` | `""` | Your MaxMind GeoLite2 licence key, for `Source = MaxMind`. |
| `File` | `""` | Your own country file or folder, for `Source = File`. |
| `UpdateDays` | `30` | How often the country database is downloaded again. |

See [geo-blocking.md](geo-blocking.md).

## RansomwareGuard
| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turn the guard on or off. |
| `AlertOnly` | `false` | `true` = only write events, block nothing. Use it for the first week. |
| `Folders` | `[]` | Folders to watch. Empty = every shared folder. Subfolders are included. |
| `SqlBackupFolders` | `[]` | Extra SQL Server backup folders. |
| `SqlAutoDetectFolders` | `true` | Also watch SQL Server data and backup folders found in the registry. |
| `Canary` | `true` | Use bait files. |
| `CanaryNames` | `000-SentinelDT-do-not-touch.docx`, `zzz-...xlsx` | Bait file names in each watched folder. |
| `SqlCanaryNames` | `000-SentinelDT-do-not-touch.bak`, `zzz-...trn` | Bait file names in SQL backup folders. Their date is set 10 years ahead, so "delete old backups" jobs leave them alone. |
| `MassChange` | `true` | Watch for many file changes at once. |
| `MassChangeFiles` | `100` | Files changed... |
| `MassChangeSeconds` | `10` | ...within this many seconds. |
| `SlowAttackWindows` | 300 in 5 min, 1000 in 60 min | Catches slower attacks. |
| `FileTypeCheck` | `true` | Check that changed files still look like their type. |
| `FileTypes` | `.bak .trn .mdf .ndf .ldf .docx .xlsx .pdf ...` | File types to check. |
| `FileTypeBadLimit` | `2` | Bad files that trigger the guard... |
| `FileTypeBadHours` | `24` | ...within this many hours. |
| `RansomSigns` | `true` | Watch for ransomware extensions and ransom notes. |
| `RansomExtensions` | about 50 | Extensions like `.lockbit`, `.phobos`, `.akira`. |
| `RansomNoteNames` | about 20 | Note names like `*HOW_TO_DECRYPT*`. |
| `SqlServiceWatch` | `true` | Event 1014 when SQL Server stops. |
| `SqlServiceStopAction` | `Alert` | `Alert`, or `Block` to also block and log off whoever stopped it. |
| `IgnoreExtensions` | `.tmp .log .lock ...` | File types that never count as changes. |
| `BanIp` | `true` | Block the attacker's IP permanently. |
| `DisableAccount` | `true` | Disable the attacker's user account. |
| `CloseSmbSession` | `true` | Close their file-sharing sessions. |
| `IncludePrivateIps` | `true` | Also block LAN IPs (most ransomware comes from an infected PC inside the network). |
| `WhitelistExempt` | `false` | `true` = never block whitelisted IPs, even in an attack. |
| `NeverDisableAccounts` | `["Administrator"]` | Accounts that are never disabled. |

See [ransomware-guard.md](ransomware-guard.md).

## CommandWatch: backup deletion
| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Watch for commands that delete shadow copies or backups (`vssadmin delete shadows`, `wbadmin delete`, `bcdedit ... recoveryenabled no` and similar). |
| `Action` | `Block` | `Block` = block the IP and log off the user. `Alert` = event 1017 only. Use `Alert` if your admins delete shadow copies by hand. |
| `LogoffSession` | `true` | Log off the user who ran it. |
| `DisableAccount` | `false` | Also disable their account. |

Commands run by SYSTEM (for example your backup software) are only alerted, never blocked.

## TrackWatch: cover-up alerts
| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Event 1018 for the checks below. |
| `LogCleared` | `true` | An event log was cleared. |
| `NewAdmins` | `true` | Someone was added to an admin group, or a new account was made. |
| `DefenderOff` | `true` | Defender protection was turned off. |

## Defender
| Setting | Default | Meaning |
|---|---|---|
| `Check` | `true` | Event 1008 when Defender protection is off or out of date, 1009 when it is fine. |
| `TurnOnRealTime` | `true` | Turn real-time protection back on if it is off (skipped when another antivirus runs Defender in passive mode). |
| `ControlledFolderAccess` | `Off` | `Off` (not touched), `AuditMode` or `Enabled`. |
| `ControlledFolders` | `[]` | Extra folders for Controlled Folder Access. |
| `RansomwareAsrRules` | `Off` | Defender's anti-ransomware rules: `Off`, `AuditMode` or `Enabled`. |

Tamper protection cannot be turned on by a script; turn it on in Windows Security or your management console.

## SelfProtect
| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Keep a protected copy in `C:\ProgramData\SentinelDT` and put back the script, `config.json`, `state.json` and tasks if they are deleted or changed (event 1011). |
| `Heartbeat` | `true` | Write event 1012 regularly, so your monitoring knows SentinelDT is running. |
| `HeartbeatMinutes` | `5` | How often. |
