# GPDT RDP for Windows 11 Home

**v0.2.0-alpha.2 · portable x64 prerelease for private LAN testing.** Download the Windows ZIP from [Releases](https://github.com/Aaron-p-saji/GPDT_RDP/releases) and extract it. Run `gpdt-rdp.exe` as a standard user. The host embeds IronRDP. Guests can use Windows Remote Desktop Connection (mstsc). No service installation, Windows patch or cloud account is required.

This build shares the **signed-in primary desktop**. View exposes everything visible there. Control lets the guest use your account, including files, apps and the host panel. Give Control only to someone you trust with the entire account. Close sensitive windows and notifications first. Use disposable systems during testing. Never forward the port to the internet or allow it on a Public network.

The binary is unsigned. The Windows executable has been exercised with Wine and FreeRDP. Native Windows 11 Home and mstsc results remain pending. See [test evidence](docs/RESULTS.md) and the [Windows checklist](docs/WINDOWS.md).

## Connect

1. Check the selected LAN IPv4 address against your adapter. The default TCP port is 3390. Limit any Windows Firewall exception to this executable, Private profile, TCP port and intended client IPs. The app does not configure firewall rules or verify the network profile.
2. Enter a unique guest name (1–20 ASCII letters, digits or underscores) and the **client's** private IPv4. Prefer one address. An aligned /24–/32 CIDR is also accepted. Every address in that range can attempt authentication for this ticket.
3. Leave **Permit Control** unchecked for View. Click **Issue 5-minute ticket**. Deliver the name and generated password privately over an independently authenticated channel. The next ticket replaces the displayed password. Starting hosting clears it. Avoid the clipboard, screenshots and saved credentials. Lost password? Revoke and issue another.
4. Add any other guests before starting. Each ticket has its own maximum role. Click **Start hosting**. Check and independently share the displayed server fingerprint. The default self-signed identity changes every run and is for lab use only. For preconfigured client trust see [managed certificates](#managed-certificates).
5. On the other PC open mstsc and enter the displayed address and port, for example `192.168.1.25:3390`. Choose **More choices → Use a different account**. Enter the exact sign-in name shown on the ticket, for example `GPDT\sam` for a guest named `sam`, and the generated password. Never supply real Windows credentials. Verify the server identity before trusting it. Cancel unexpected warnings or mismatches. A fingerprint shown only after credentials have been sent cannot protect that exchange.
6. Check the guest name, peer and role on the host. Within 30 seconds choose **Allow View**, **Allow Control** where permitted, or **Deny**. The five-minute ticket deadline still applies. Unanswered requests expire. The client may show a blank window while approval is pending. Desktop capture and input remain blocked until approval. When Control is requested, you can reduce it to View.
7. Select a ticket and press **Revoke selected** to end it. Other unused tickets stay valid. **Stop all** clears the run and shuts the listener. Restart to issue fresh tickets. Lock, user disconnect, suspend or loss of the panel should also stop hosting. Stop manually before leaving the PC.

## If Windows cannot connect

Start with a fresh ticket on the host. From the client, use `mstsc /prompt /v:192.168.1.25:3390` with the actual host IP and port. Choose a different account if Windows offers a saved identity. Check that the ticket uses the address of the connecting PC. Keep the panel visible on the host during login. A certificate prompt confirms a server responded. It does not prove ticket acceptance. Verify the identity independently.

| Host message | What to check |
|---|---|
| IP blocked | Use the client address observed by the host for the intended device. Do not broaden the subnet just to connect. |
| No unused ticket | Stop and issue a new ticket. Every approved, declined, timed-out or abandoned reservation consumes its password. |
| TLS/NLA failed | Verify the server certificate, choose the guest sign-in name shown in the panel and enter the generated password. Check client policy without disabling NLA. |
| Use GPDT\name | Select a different account. An unrelated Windows domain or email identity is unsupported. |
| Awaiting approval | Choose Allow View or the permitted Control option on the host before the countdown ends. |
| Client left or desktop failed | Note the exact message, whether approval appeared and the two codes under See details. Share no passwords or screenshots containing credentials. |

Windows error 0x904 with extended code 0x7 indicates a denied connection. It does not identify which check failed. Use the host message to narrow it down.

## Limits

- One connection at a time. A valid authentication consumes the ticket on reservation, even on local denial or a dropped connection. Wrong passwords do not consume it. Reconnection requires a new ticket. A shared secret proves possession only.
- View ends after ten minutes. Control ends after five minutes without remote input or thirty minutes total. The timer shows the nearest cutoff. Remaining open tickets expire independently. The listener remains on until stopped even when no tickets are left.
- RAM-only ticket state with OS randomness and best-effort cleanup. Protocol libraries may retain copies in process memory. No disk password database, clipboard redirection, drive sharing, audio, independent Windows logon, secure desktop or elevation support. The host captures up to eight full frames per second at up to 4096 pixels per side.
- TLS 1.2 or 1.3 and Hybrid CredSSP are required. The ticket name can be bare or prefixed with `GPDT\`, `.\`, the listening IPv4 address or the host computer name. Work domain names and account email addresses are unsupported. Client policies can prohibit this connection. Keep those policies intact. [Microsoft's host edition documentation](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access) applies to its built-in Remote Desktop service. Review licensing for your use.

## Managed certificates

Optional for administrators with an existing trusted certificate infrastructure. Obtain a valid server-authentication certificate with an IP subject alternative name for the selected private address, the PEM chain (leaf first) and its matching unencrypted DER PKCS#8 key. Keep the source key in protected storage. Use a new private local folder and the same Windows user that will host.

```powershell
.\tools\PrepareIdentity.ps1 -Chain C:\Private\chain.pem -KeyDer C:\Private\key.der -Destination C:\Private\GPDT1 -Address 192.168.1.25 -Port 3390
.\gpdt-rdp.exe --managed-dir C:\Private\GPDT1
```

The helper uses Windows PowerShell and user-scoped DPAPI. It leaves the original key untouched. Protect that file separately. Use the same IP and port in the app. Share only the generated **Guest.rdp** after verifying its contents. It requires server authentication and disables automatic reconnect and common redirection options. The client must already trust the issuer. No trust roots are installed. Do not proceed on warnings. The host checks key matching, validity dates and IP, while chain trust and server usage checks belong to the client. Failed managed configuration stops startup. Launching without the argument chooses the lab identity. To renew, stop hosting, prepare a new protected folder and restart with the new path. Windows DPAPI and strict mstsc behavior still need native verification.

## Build and test

Use current stable Rust with Windows x64 build tools. Run `cargo test --locked` and `cargo build --release --locked`. The GNU cross-build uses MinGW-w64 and `cargo build --release --locked --target x86_64-pc-windows-gnu`. See THIRD-PARTY.txt for dependencies.

The optional integration suite runs on Linux with xfreerdp3, an isolated X display and a loopback socket. Set FREERDP to the executable path if needed. Run `cargo test --locked -- --include-ignored`. The fixture creates temporary secrets, supplies them through stdin, checks the certificate pin and uses synthetic pixels. No real Windows credentials are needed.

[Roadmap](PLAN.md) · [Original review](docs/REVIEW.md) · [Access design](docs/ACCESS.md) · [Optional AWS design](docs/AWS.md) · [Issue tracker](https://github.com/Aaron-p-saji/GPDT_RDP/issues/1)
