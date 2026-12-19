# Windows 11 Home acceptance record

Issue [#2](https://github.com/Aaron-p-saji/GPDT_RDP/issues/2) stays open until this matrix runs on two disposable Windows PCs. The build machine runs Linux. No native Windows result is inferred from a cross-build or a synthetic client.

Use a standard-user Home host and a second Windows PC on an isolated Private network. Close sensitive apps. Use a fresh temporary guest and no saved Windows credentials. Run `./tools/WindowsBaseline.ps1 -HostBinary .\gpdt-rdp.exe` on the host and `./tools/WindowsBaseline.ps1` on the client. Record both JSON summaries, release tag, date, negotiated protocol where available and elapsed stop times. Never attach usernames, IPs, certificates, secrets, raw logs or screenshots. Mark each case Pass, Fail or Blocked and link failures to the issue. Repeat for each candidate.

| Check | Expected result for the new build | Windows result |
|---|---|---|
| Start and connect via mstsc using address and port | Confirm the identity warning and credential-prompt order. Cancel on unexpected identity. Test valid trust and name mismatch separately. | Pending |
| Correct guest, wrong guest, wrong peer and no NLA | Only the correct combination may reach approval. No frames before approval. | Pending |
| Two guests at one IP with different roles | Approve View. Check mouse, scroll, typing, paste and redirection have no effect. Use a fresh Control ticket and try ordinary input in an empty editor. | Pending |
| Denial, approval timeout, expiry and duplicate use | No session or reusable password after a reservation ends. | Pending |
| Disconnect and revoke with a modifier held | No stuck input. Old grant cannot reconnect. A different issued ticket remains usable. | Pending |
| Stop during handshake, approval and sharing | Port closes and grants clear. Time socket closure on 20 runs at 1080p and 4K, report p95. | Pending |
| Lock, suspend, switch user and change input desktop | Sharing ends, with no automatic resume or control of a protected desktop. | Pending |
| Certificate rollover and strict profile | Check valid, expired, wrong-name, untrusted and renewed identities. Include OS credential delegation restrictions. | Pending |

Baseline commit 9e89afc supports reusable guest credentials and a global control switch. For that build mark ticket and approval cases unavailable. Record differences against the new build explicitly. Do not loosen security settings to pass a test.
