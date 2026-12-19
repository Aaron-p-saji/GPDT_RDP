# v0.2.0-alpha.2 sign-in verification

**Windows x64 prerelease for isolated LAN testing.** Executable SHA-256 `d23153f9c63ace829c17aeb6330d139cdaa8757babc2d77a88a9abe6f01d8b9c`. This section supersedes the earlier release evidence below.

- Reproduced a valid ticket being rejected after successful NLA when the client supplied the GPDT prefix on the previous version. The host used to reject every qualified guest identity. In this build the server offers and validates explicit local aliases for the same guest and checks the ticket password, source and role as before.
- All 11 Linux tests passed, including the FreeRDP integration test with bare, GPDT, dot and host IP prefixes, rejection of another domain, delayed approval, denial, timeout, incorrect credentials and certificate mismatch. Windows-target Clippy passed with warnings denied. Ten Windows-target unit tests passed under Wine. The Linux-only FreeRDP fixture was skipped in that Windows test binary.
- The actual executable was tested using Wine with a FreeRDP client and a GPDT-qualified guest. The client stayed connected through a 12-second delay before approval. The client display was blank during the wait, showed the test desktop after local approval and disconnected on revocation. The host now allows up to 30 seconds within the ticket lifetime. No user desktop frames or input are authorized while pending.
- A generic denial code cannot establish that the observed Windows issue had this exact cause. Native Windows 11 Home and mstsc, Windows client credential policies, DPAPI and session notifications still need validation. See [Windows acceptance](WINDOWS.md).

---

# v0.2.0-alpha.1 validation

**Experimental and unsigned.** The build and test host runs Linux. Wine 10.0 ran the Windows executable on a disposable virtual display. FreeRDP 3.15.0 ran on a second virtual display on the same computer. No Windows 11 Home PC or Microsoft mstsc instance was available. These results support a private LAN lab trial only.

Executable SHA-256 `2c9023b67561eb5fac7e6b69d51e8495717e86f5f74d79bcc04c54036c9f5d94`. The runtime revision is 286fda8. Commit 077710e adds tests only.

## Reproducible test coverage

- Rust formatting and Clippy for the Windows target with all targets and warnings denied passed. The optimized x86_64-pc-windows-gnu build used the locked dependency graph. The pinned ring provider has a deprecation note concerning post-quantum support. A scoped annotation documents that provider choice. Revisit it before stable release.
- Linux ran 10 tests including the opt-in FreeRDP fixture. All passed. The Windows test executable under Wine ran the same nine non-interactive tests, all passing. The remaining test requires an isolated Linux X display. See the [build instructions](../README.md#build-and-test).
- Unit coverage includes same-IP guest selection, overlapping ranges, absent or mismatched credentials, domain rejection, role downgrade, revocation, expiry boundaries, racing reservations, stale snapshots, reactivation gates, restart, certificate rotation, IP name and date checks and mismatched keys. In-memory TLS connections negotiated 1.2 with a 1.2-only peer and 1.3 when both were offered.
- The FreeRDP integration test uses the production authorization path and synthetic display. It exercises approved View, approved Control, denied approval, incorrect password, TLS without NLA, incorrect server fingerprint, an excluded source supplied to the admission function and an unanswered request. UI and network-profile behavior are outside that fixture.

## Executable smoke checks

| Test | Observation on the final Windows EXE under Wine |
|---|---|
| Issue and start | Generated a ticket, cleared the displayed password at Start and displayed the fingerprint. The client used the exact SHA-256 pin. |
| Consent | Host showed the alias, peer, role and countdown. After approval the client displayed the host's real test desktop. |
| View and Control | A remote mouse click on the host's guest row left it unselected in View and selected it in Control. Separate sessions used fresh tickets. |
| Revoke | FreeRDP exited after both revocations. Observed local click-to-process-exit times were approximately 0.175 and 0.171 seconds including automation overhead. Two samples cannot establish p95. |
| Deny and Stop | Deny ended the attempt and marked the ticket closed. Stop while pending cleared all tickets and ended the attempt. |
| Timeout | A preliminary 20-second window outlasted the client's approximately nine-second activation timeout. With the final eight-second limit, an unanswered request closed the ticket and disconnected the client. |

Trace review and package inspection found no real ticket material in the deliverables. The app does not persist issued credentials. It cannot guarantee erasure of copies inside protocol libraries, Windows controls, a guest's clipboard or operating system memory.

## Outstanding before stable use

Follow the [two-PC checklist](WINDOWS.md). Wine reports WTS session registration as a stub. Windows lock, switch, suspend, secure desktop, held keys, keyboard layouts, live resolution changes, channel redirection, sustained performance and actual firewall behavior remain unverified. The PowerShell helpers, Windows DPAPI provisioning, certificate prompt order and strict mstsc trust path require native checks. The approval window may need tuning for other clients.

See [#2](https://github.com/Aaron-p-saji/GPDT_RDP/issues/2), [#5](https://github.com/Aaron-p-saji/GPDT_RDP/issues/5) and [#6](https://github.com/Aaron-p-saji/GPDT_RDP/issues/6). The original design and review describe the earlier baseline. The [README](../README.md) documents current behavior.
