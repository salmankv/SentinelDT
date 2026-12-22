# Ransomware guard

The guard watches your shared folders and SQL Server folders, and stops an attack as early as it can: it blocks the attacker's IP, disables their account and closes their file-sharing sessions.

It is **off by default**, because blocking an account is a strong reaction. Start with `AlertOnly` for a week.

## How it spots an attack

| Check | What it looks for | Setting |
|---|---|---|
| Bait files | Any change, rename or delete of a bait file. Two bait files go in every watched folder (`000-SentinelDT-do-not-touch.docx` and `zzz-SentinelDT-do-not-touch.xlsx`), so they are first and last in name order, where ransomware tends to start. SQL backup folders get `.bak` and `.trn` bait files. | `Canary`, `CanaryNames`, `SqlCanaryNames` |
| Mass change | 100 files changed within 10 seconds. | `MassChange`, `MassChangeFiles`, `MassChangeSeconds` |
| Slow attack | 300 files in 5 minutes, or 1000 in an hour, for ransomware that works slowly to stay hidden. | `SlowAttackWindows` |
| File type check | A changed `.bak`, `.mdf`, `.docx`, `.pdf`, `.jpg` and similar file that no longer looks like its type (its first bytes are wrong and its content looks random, which is what encryption does). 2 such files within 24 hours trigger the guard. | `FileTypeCheck`, `FileTypes`, `FileTypeBadLimit`, `FileTypeBadHours` |
| Ransomware signs | A new file with a known ransomware extension (`.lockbit`, `.phobos`, `.akira` and about 50 more) or a ransom note name (`*HOW_TO_DECRYPT*` and about 20 more). | `RansomSigns`, `RansomExtensions`, `RansomNoteNames` |
| SQL Server stopped | A SQL Server service stops. Ransomware stops it to unlock the database files before encrypting them. | `SqlServiceWatch`, `SqlServiceStopAction` |

Two related watches run even when the guard is off, because they are cheap and almost never wrong:
- **Backup deletion** (event 1017): commands that delete shadow copies or backups. See `CommandWatch`.
- **Cover-up** (event 1018): event log cleared, new admin, Defender turned off. See `TrackWatch`.

## Which folders are watched
- `Folders` empty (default): every shared folder on the server, except admin shares like `C$`, `SYSVOL` and `NETLOGON`.
- `Folders` with paths: only those, like `["D:\\Shares", "E:\\Finance"]`.
- Always: SQL Server data, log and backup folders found in the registry (turn off with `SqlAutoDetectFolders`), plus `SqlBackupFolders`.

Subfolders are included. `-Status` lists the watched folders.

## Turn it on

1. Open `C:\SentinelDT\config.json` in Notepad as Administrator.
2. In the `RansomwareGuard` section set:
   ```json
   "Enabled": true,
   "AlertOnly": true,
   ```
3. Save. Within 5 minutes the guard task starts and the bait files appear.
4. Check:
   ```powershell
   C:\SentinelDT\sentineldt.ps1 -Status
   ```
   You should see `Ransomware: ON guard Running, ALERT ONLY` and the watched folders.
5. Tell your users the `do-not-touch` files are there on purpose.
6. Watch events 1005 for a week. If a normal job causes alerts, adjust the settings (see below).
7. Set `"AlertOnly": false`. From now on attacks are blocked.

**Test it safely** while `AlertOnly` is `true`: from another PC, open a watched share and rename `000-SentinelDT-do-not-touch.docx`. Event 1005 should appear within seconds. The guard puts the bait file back.

## What happens in an attack

When `AlertOnly` is `false`:
1. **Event 1005** (Error) with the reason, the IP, the user, the program and every action taken.
2. **IP blocked permanently** in Windows Firewall (`BanIp`). LAN IPs are blocked too (`IncludePrivateIps`), because most ransomware comes from an infected PC inside the network.
3. **User account disabled** (`DisableAccount`), local or domain. Never the built-in Administrator, system accounts or anything in `NeverDisableAccounts`. For a domain account the ActiveDirectory PowerShell module must be on this server; otherwise the event says to disable it on the domain controller.
4. **File-sharing (SMB) sessions closed** (`CloseSmbSession`).

If the guard cannot tell which PC or user made the change (for example a program running on the server itself), it only alerts and blocks nothing.

Whitelisted IPs are blocked too, unless `WhitelistExempt` is `true`. A whitelisted office PC can still be infected.

## After an attack

1. Find the infected PC (the event names its IP and user) and take it off the network.
2. Check the watched folders and restore damaged files from backup.
3. When the PC is clean, lift the block and enable the account:
   ```powershell
   C:\SentinelDT\sentineldt.ps1 -Unban 192.168.1.50
   Enable-LocalUser -Name jsmith                 # local account
   Enable-ADAccount -Identity jsmith             # domain account (on a domain controller)
   ```

## False alarms

| Cause | Fix |
|---|---|
| A backup or sync job rewrites many files at once | Raise `MassChangeFiles`, or leave its folder out of `Folders`. |
| A program uses temporary files with its own extension | Add the extension to `IgnoreExtensions`. |
| Admins stop SQL Server for maintenance | Keep `SqlServiceStopAction` on `Alert` (the default). |
| Admins delete shadow copies by hand | Set `CommandWatch.Action` to `Alert`. |
| Someone opened a bait file by mistake | Opening does not count, only changing, renaming or deleting. Tell your users to leave them alone. |

## Turn it off
Set `"Enabled": false` in `RansomwareGuard`. The guard task stops watching within 5 minutes. Bait files are removed by `-Uninstall`.
