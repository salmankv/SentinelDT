# Security policy

## Reporting a problem
If you find a security problem in SentinelDT, please report it privately so it can be fixed before it is public:

1. Open the **Security** tab of this repository.
2. Press **Report a vulnerability** and describe the problem, how to reproduce it and which version you used.

Please do not open a public issue for security problems.

You will get an answer as soon as possible. Once a fix is released, the report can be made public, with credit to you if you like.

## Supported versions
Only the latest release gets security fixes. Update by downloading it and running `-Install` again; your settings and bans are kept.

## Good to know
- SentinelDT runs as SYSTEM through scheduled tasks. Its folders `C:\SentinelDT` and `C:\ProgramData\SentinelDT` are locked to SYSTEM and Administrators.
- It sends nothing anywhere. The only network access is the country database download when geo-blocking is on.
- Download it only from this repository's releases page.
