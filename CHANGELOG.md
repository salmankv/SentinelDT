# Changelog

## 2.2 (2026-12-22)
First public release.
- Brute-Force Lockout: bans an IP for 24 hours after 3 failed logins in 10 minutes (Windows, RDP, SQL Server), permanently on the 3rd ban. RDP failures without an IP are caught through event 140.
- Password Spray Defense (event 1015) and Login Radar for logins from a new IP (event 1016).
- Optional login sources: IIS FTP, IIS basic auth, MySQL, WinRM.
- Geo-Fence: allow-list and block-list modes, with DB-IP Lite, MaxMind or your own file.
- Ransomware Shield: bait files, mass and slow file-change detection, file type check, known ransomware extensions and ransom notes, SQL Server backup bait files and SQL Server stop alert (event 1014). AlertOnly mode for testing.
- Backup Lock (event 1017) and Tamper Alerts (event 1018).
- Microsoft Defender check (events 1008 and 1009).
- Self-Healing: protected copy, self-repair task (events 1011 and 1013) and heartbeat (event 1012).
- One settings file, `config.json`.
