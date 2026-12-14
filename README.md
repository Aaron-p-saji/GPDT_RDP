# GPDT RDP

An experimental, portable RDP host for a signed-in Windows 11 Home x64 desktop. Download the ZIP from [Releases](https://github.com/Aaron-p-saji/GPDT_RDP/releases), extract it and run `gpdt-rdp.exe` as a standard user. The portable executable embeds IronRDP. No separate server, viewer, service installation or Windows system-file changes are needed.

**Prerelease for trusted LAN testing.** The executable is unsigned. The protocol has been tested with FreeRDP on Linux using a synthetic display. Live capture, input and Microsoft Remote Desktop Connection on Windows still require testing. Avoid sensitive machines. Do not forward the port or allow it on public networks.

## Security roadmap

See the [implementation plan](PLAN.md), [review of the alpha](docs/REVIEW.md), [proposed guest tickets](docs/ACCESS.md), [optional AWS design](docs/AWS.md) and [GitHub work tracker](https://github.com/Aaron-p-saji/GPDT_RDP/issues/1). The current alpha uses reusable guest credentials for the hosting run. Tickets and per-guest roles are planned. AWS approvals are an optional proposal.

## Connect from another PC

1. On the host, sign in and close any private windows. Check the suggested IP against the LAN adapter in Windows network properties. The default TCP port is 3390.
2. On the client, find its IPv4 address in network properties. On the host enter a guest name such as `sam`, that client's IP and a **new random password** of 14–64 visible ASCII characters with no spaces. Use a separate password for each person. Never enter a real Windows password. Click **Add**. Repeat for additional people.
3. Leave keyboard and mouse off for viewing. Enabling them gives **every allowed guest full interactive access to your existing signed-in desktop**, including files, apps and the host panel. Only enable this for someone you trust with that account.
4. Choose **Start hosting**. If Windows Firewall asks, allow access only on your trusted private network. If a rule is needed, limit it to the executable, private profile, chosen TCP port and approved source IPs. The app never edits firewall rules.
5. On the other Windows PC, press Win+R, type `mstsc` and enter the address shown in the panel, for example `192.168.1.25:3390`. Choose **Use a different account** and enter the guest name and password. Avoid saved or domain credentials. Check the self-signed certificate against the host's SHA-256 fingerprint over a trusted channel. If needed, export the presented certificate in DER format and run `Get-FileHash .\host.cer -Algorithm SHA256`. Cancel if you cannot verify the server. A new identity is created every time hosting starts.
6. **Stop sharing** ends hosting and clears all guests. Closing the app also stops it. A guest disconnect leaves the host available for another connection. Stop before changing permissions or leaving the machine.

## Access and limitations

- Only RFC 1918 IPv4 addresses are accepted. Prefer individual addresses. A rule like `192.168.1.0/24` permits the whole subnet to attempt authentication for that guest. Only aligned /24 through /32 networks are accepted. DHCP may change an address.
- The server checks the TCP peer address and supplies only matching guest credentials to CredSSP. TLS and Network Level Authentication are required. Credentials are held in process memory, with no password database or guaranteed memory erasure. The app handles one connection at a time. An allowed source can occupy the listener.
- This shares the current primary display, up to 4096 pixels per side, at up to 8 captures per second. Full-frame updates can be expensive. No independent logins, unattended startup, clipboard, audio, file redirection, secure desktop or elevation support. Keep Windows unlocked while using it. The app requests lock and disconnect notifications to stop sharing. Always stop manually before switching users.
- [Microsoft documents supported Windows host editions](https://learn.microsoft.com/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access). GPDT does not enable Microsoft's built-in host on Home. Check the Windows license terms that apply to your intended remote use.

## Build and verify

Use current stable Rust (tested with 1.100.1). On x64 Windows with the Rust MSVC toolchain and Visual Studio C++ Build Tools, run `cargo test --locked` and `cargo build --release --locked`. The executable is under `target/release`. The published GNU cross-build uses `cargo build --locked --release --target x86_64-pc-windows-gnu` with MinGW-w64. See THIRD-PARTY.txt for dependencies.

The optional `cargo test --locked -- --ignored --nocapture` fixture listens only on loopback port 33999 for one client for 20 seconds. It provides a synthetic green display and ignores input. Use the test-only credentials in src/tests.rs. For negative cases set GPDT_EXPECT_DENIAL to `LogonDenied` or `security protocol mismatch` before starting the fixture, then try a wrong password or TLS without NLA respectively.

### Windows acceptance checklist

- On two Windows PCs, confirm guest sign-in via mstsc, certificate verification, actual primary-screen refresh and view-only input rejection.
- Repeat with a second guest at another address. Verify wrong-password, unlisted-IP and wrong-guest/IP combinations never show a frame.
- Enable control in a disposable session. Check typing, clicking, scrolling, high DPI, disconnect with a modifier held and reconnect.
- Verify Stop, app exit, lock and user switching terminate sharing. Confirm the port closes and old credentials no longer work after restarting.
