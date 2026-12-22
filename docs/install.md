# Installing SentinelDT

## Before you start
- Windows Server 2016 or newer.
- Windows PowerShell 5.1, which is part of Windows. PowerShell 7 is not needed.
- An administrator account. Every command below runs in **PowerShell as Administrator** (right-click PowerShell, then **Run as administrator**).
- The public IP you manage the server from. You will whitelist it right after installing.

## The easy way: git
```powershell
git clone https://github.com/salmankv/SentinelDT.git C:\SentinelDT-setup
powershell -ExecutionPolicy Bypass -File C:\SentinelDT-setup\sentineldt.ps1 -Install
```
That is all. Files from `git clone` need no unblocking. Keep `C:\SentinelDT-setup` for updates.

## No git? Download the script
```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
New-Item -ItemType Directory -Force C:\SentinelDT-setup | Out-Null
Invoke-WebRequest https://github.com/salmankv/SentinelDT/releases/latest/download/sentineldt.ps1 -OutFile C:\SentinelDT-setup\sentineldt.ps1
Unblock-File C:\SentinelDT-setup\sentineldt.ps1
powershell -ExecutionPolicy Bypass -File C:\SentinelDT-setup\sentineldt.ps1 -Install
```
The first line turns on TLS 1.2, which older servers need to talk to GitHub. `Unblock-File` removes the "downloaded from the internet" mark.

## Or Download ZIP
On the GitHub page press **Code**, then **Download ZIP**. Then:
```powershell
Unblock-File $HOME\Downloads\SentinelDT-main.zip
Expand-Archive $HOME\Downloads\SentinelDT-main.zip C:\SentinelDT-setup -Force
powershell -ExecutionPolicy Bypass -File C:\SentinelDT-setup\SentinelDT-main\sentineldt.ps1 -Install
```

## About `-ExecutionPolicy Bypass`
Windows blocks unsigned scripts by default. `-ExecutionPolicy Bypass` allows only this one run and does not change your server's policy. If you see *"running scripts is disabled"* or *"is not digitally signed"*, use the commands above exactly, including `Unblock-File` for downloads.

The installer copies itself to `C:\SentinelDT` and shows what is on.

## Then whitelist yourself
```powershell
C:\SentinelDT\sentineldt.ps1 -Whitelist 203.0.113.10
C:\SentinelDT\sentineldt.ps1 -Whitelist 198.51.100.0/24
```
The install summary also shows the IP you are connected from right now and whether it is whitelisted.

## Check it
```powershell
C:\SentinelDT\sentineldt.ps1 -Status
```

## What the installer changes on your server
So nothing comes as a surprise:
- **Folder `C:\SentinelDT`:** the script, `config.json` (settings), `state.json` (bans), `ban.log` and status files. Only SYSTEM and Administrators can open it.
- **Hidden folder `C:\ProgramData\SentinelDT`:** a protected copy used by the self-repair.
- **Scheduled tasks:** `SentinelDT` (on every failed login and every 5 minutes), `SentinelDT-Guard` (ransomware guard), `SentinelDT-Geo` (geo-block rules) and `SentinelDT-Repair` (self-repair). All run as SYSTEM.
- **Windows Firewall rules** in the groups `SentinelDT`, `SentinelDT-Geo` and `SentinelDT-Ransomware`.
- **Event log source `SentinelDT`** in the Application log.
- **Audit policy:** logon (success and failure), file system, process creation with command line, user account and security group changes. SentinelDT needs these events to see attacks.
- **RDP operational log** (`RdpCoreTS`) is turned on, for event 140.
- **Microsoft Defender:** if real-time protection is off, it is turned on (`Defender.TurnOnRealTime`). Nothing else in Defender changes unless you ask for it in `config.json`.

## Updating
```powershell
git -C C:\SentinelDT-setup pull
powershell -ExecutionPolicy Bypass -File C:\SentinelDT-setup\sentineldt.ps1 -Install
```
Without git, download the new `sentineldt.ps1` the same way as above and run `-Install` again. Settings, whitelist and bans are kept. New settings are added to `config.json` with their default values.

Do not edit `C:\SentinelDT\sentineldt.ps1` in place: the self-repair puts the installed copy back within 5 minutes. Edit a copy and install that.

## Installing on many servers
Copy `sentineldt.ps1` and, if you like, your own `config.json` to each server. Put `config.json` in `C:\SentinelDT` before running `-Install`, and the installer uses it. For example, with PowerShell remoting:
```powershell
$servers = 'srv1', 'srv2'
foreach ($s in $servers) {
    Copy-Item .\sentineldt.ps1 "\\$s\C$\Temp\" -Force
    Invoke-Command -ComputerName $s { powershell -ExecutionPolicy Bypass -File C:\Temp\sentineldt.ps1 -Install }
}
```
Geo-blocking asks a question when it would block your own connection, so for unattended installs whitelist your management IPs in `config.json` first.
