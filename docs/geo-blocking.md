# Geo-blocking

Geo-blocking drops connections from countries you choose, using Windows Firewall. Most RDP and SQL Server attacks come from a handful of countries, so this removes a lot of noise before anyone even tries a password.

It is **off by default**.

## Two modes

| Mode | What it blocks | Good for |
|---|---|---|
| `AllowList` | Every country **except** the ones in `Countries` | A server used only from your own country or a few countries |
| `BlockList` | **Only** the countries in `Countries` | A public server where you only want to shut out certain countries |

Countries are two-letter ISO codes: `SA` Saudi Arabia, `AE` United Arab Emirates, `IN` India, `US` United States, `GB` United Kingdom, `DE` Germany and so on.

## Never blocked
- IPs and ranges in your whitelist.
- Private (LAN) addresses: 10.x, 172.16-31.x, 192.168.x, and similar IPv6 ranges.
- The server's own IPs.

## Turn it on without locking yourself out

1. **Whitelist every IP you manage the server from.** This is the most important step.
   ```powershell
   C:\SentinelDT\sentineldt.ps1 -Whitelist 203.0.113.10
   ```
   If your home or mobile IP changes often, whitelist your provider's range, or use a VPN with a fixed IP.
2. Open `C:\SentinelDT\config.json` and set the `GeoBlock` section, for example "allow only Saudi Arabia and the UAE":
   ```json
   "GeoBlock": {
     "Enabled": true,
     "Mode": "AllowList",
     "Countries": ["SA", "AE"],
     "Ports": [],
     ...
   }
   ```
   Or "block two countries on RDP and SQL Server only":
   ```json
   "Mode": "BlockList",
   "Countries": ["XX", "YY"],
   "Ports": [3389, 1433],
   ```
3. Save, then build the rules now instead of waiting 5 minutes:
   ```powershell
   C:\SentinelDT\sentineldt.ps1 -GeoUpdate
   ```
4. Check:
   ```powershell
   C:\SentinelDT\sentineldt.ps1 -Status
   ```
   You should see `Geo-block : ON` with the number of firewall rules and blocked ranges.

### The lock-out check
Before it applies the rules, SentinelDT looks at who is connected right now over RDP, WinRM or SSH. If the new rules would block one of those connections:
- when you run `-GeoUpdate` yourself, it asks whether to whitelist that IP;
- when it runs in the background, it does not apply the rules and writes event 1007.

Only use `-GeoUpdate -Force` if you are sure; it skips this check.

**Locked out anyway?** Use your hosting provider's console (or the server's physical console), then either whitelist your IP or set `"Enabled": false`. The rules are removed within 5 minutes, or at once with `-GeoUpdate`.

## Country database

| `Source` | What it is | What you need |
|---|---|---|
| `DbIpLite` (default) | DB-IP Lite, free, licensed CC BY 4.0 | Nothing. It downloads by itself from download.db-ip.com |
| `MaxMind` | MaxMind GeoLite2 Country | A free MaxMind account and licence key in `MaxMindLicenseKey` |
| `File` | Your own file | `File` set to a CSV with `start IP, end IP, country` per line, or a folder with the GeoLite2 Country CSV files |

The database is downloaded again every `UpdateDays` days (default 30). If a download fails, the old database is kept and used. The files are stored in `C:\SentinelDT\geo`.

A server without internet access can use `Source = File` with a file you copy in yourself.

## Changing countries or turning it off
Edit `config.json` and save. SentinelDT notices the change and rebuilds the rules within 5 minutes (or run `-GeoUpdate`). With `"Enabled": false` the geo rules are removed.

## Events
| Event | Meaning |
|---|---|
| 1006 | Geo-block rules built, or removed because geo-blocking was turned off |
| 1007 | Rules not applied (would block a connected admin) or the update failed, with the reason |
