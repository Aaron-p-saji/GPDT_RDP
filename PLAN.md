# GPDT RDP implementation plan

1. Build a portable x64 Windows app. Keep Windows services, licensing, firewall rules and startup settings unchanged.
2. Bind one private LAN address only on demand. Filter each incoming source against guest-specific IPv4 addresses or subnets before starting RDP. Require TLS and CredSSP with a fresh server identity per hosting run.
3. Share the current primary desktop through GDI. Route optional keyboard and mouse control through SendInput. Keep a visible stop control and show the peer address.
4. Test access decisions, build the EXE and publish an experimental prerelease.
5. Before stable release, verify Microsoft mstsc on two Windows machines, test denial cases, monitor CPU and latency and review authentication and lock-screen handling. See README for the test matrix.
