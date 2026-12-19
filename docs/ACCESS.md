# Proposed LAN ticket and desktop controls

> This is the original design. See [runtime limits](../README.md#limits) and [current evidence](RESULTS.md). This prerelease uses an eight-second approval window and ends View sessions after ten minutes.

[Plan](../PLAN.md) · [Current implementation](REVIEW.md) · [Optional AWS extension](AWS.md)

**Design for the next release.** Preserve one signed-in primary desktop, one active connection, a standard Windows process and a stock Remote Desktop Connection client. No system patches, service, port forwarding, new Windows accounts or custom client plug-in. A ticket is a host-side permission record. The client still enters an ordinary temporary guest name and password. This does not require a custom RDP authentication field or a Kerberos ticket.

## What the operator and guest do

1. The operator selects a trusted adapter, types the expected client address, chooses **View** or explicitly authorizes **Control**, and sets a time limit. Default to a single IP and View. Warn that Control operates the existing Windows account. Keep the listener off until local start.
2. The host generates a unique guest alias and random one-time password with at least 128 bits of entropy from the OS. Show the secret once, only while no session is streaming. Never put it in a URL, command line, QR log, saved RDP file or clipboard by default. Send it over an independently authenticated private channel. If the guest loses it, revoke and reissue.
3. The guest connects via mstsc to the displayed address and port. Verify the host using a trusted certificate or the agreed verification process below. Use only the temporary guest credentials. Disable saving and automatic reuse of Windows credentials.
4. The host checks the socket peer, negotiates NLA, binds the authenticated guest to an unexpired grant and requests local approval. The prompt displays guest, actual peer, requested rights and remaining time. The operator may deny or reduce Control to View. Silence denies. No desktop pixels or remote input while pending.
5. A persistent banner shows identity, role, elapsed time, remaining time and **End session**. **Revoke** invalidates a pending grant or ends its active session. **Stop all** closes the listener and clears all grants. Disable issuance and privilege increases during an active session. Reconnect requires a fresh grant and approval.

A shared password proves possession only. A guest may disclose it to someone else on the same network. For sensitive cases, confirm the named person over a separate channel before approval. A user who already controls the Windows account can interact with the host app and other programs. An ordinary same-desktop button cannot reliably distinguish physical and synthetic input. Do not promise a secure operator boundary after handing over control. Keep control restricted to people trusted with the account.

## State and authorization

```mermaid
stateDiagram-v2
    [*] --> Issued
    Issued --> Pending: Verified identity and atomic reservation
    Issued --> Closed: Revoke or expire
    Pending --> Active: Local approval and single-use commit
    Pending --> Closed: Deny, disconnect, timeout or revoke
    Active --> Closed: End, revoke, expiry or unsafe desktop
    Closed --> [*]
```

| Record | Contents and lifetime |
|---|---|
| Grant | Random 128-bit ID, host run ID, generation, normalized unique alias, exact peer or approved CIDR, maximum role, issuance and monotonic expiry, state. RAM only. |
| Secret | Separately held generated password for the pinned CredSSP backend. Minimize copies and erase owned buffers on use, denial, expiry or Stop. No claim of erasing library or OS copies. |
| Reservation | Connection ID, matched grant generation, verified principal, observed peer, approval deadline and optional cloud request ID. A reservation is exclusive and has no desktop rights. |
| Session | Session ID, effective role, cancellation signal, hard deadline, activity timestamp and optional cloud lease. No transferable reconnect token. |

**Starting policy for tests.** Redeem within 5 minutes. Approve within 20 seconds or before grant expiry, whichever comes first. Limit active sessions to 30 minutes. End Control after 5 minutes without accepted user input. For View, require local reconfirmation every 10 minutes while the feed is paused. A new approval cannot extend the hard deadline. Measure real mstsc timeouts before fixing these defaults. If the client cannot tolerate a pending handshake, require a short local approval window before connection and revalidate the exact identity and peer at bind. Do not silently skip consent.

### Code changes in order

| Component | Implementation and invariant |
|---|---|
| New grant module | Use one serialized owner for grant transitions, an injectable clock and explicit close reasons. Failed authentication never reserves an arbitrary user's grant. Two verified attempts racing for one grant produce at most one reservation. A stale snapshot cannot override a later revoke. |
| src/main.rs | Apply peer limits first. Configure only matching credentials. Start with inert display and input implementations. Require authenticated CredSSP origin, verify the negotiated principal against the eligible record and reject missing, conflicting or unsupported identity forms. Check the pinned backend's binding of the authenticated principal to the delegated name before enabling roles. If that binding cannot be established, restrict each handshake to one eligible principal or deny. |
| IronRDP seam | Evaluate CredentialValidator::validate_received, PendingSession::captured_identity and ConnectionBinder::bind_connection against the locked versions. ClientInfo alone is insufficient. Do not derive a role from the first matching IP. Reserve once, then confirm reservation, consent, generation, deadlines and any online claim at the last gate before installing live handlers. Keep placeholders inert on every failure. Binder runs once per initial connection. Recheck the shared session guard on later resize and every frame/input. |
| src/ui.rs | Replace the global checkbox and disabled guest list with per-guest permissions, pending decisions and live revoke. Use typed events carrying IDs and generation numbers. Keep the message pump responsive. Signal cancellation before awaiting worker shutdown. Discard stale approvals. Never show a new secret to a connected guest. |
| src/desktop.rs | Check live authorization before capture, before publishing a frame and before cursor, keyboard or mouse injection. Discard late frames. Release held keys and buttons on teardown when safe on the original desktop. Check SendInput return counts. Respect Windows privilege restrictions. No attempts to interact with UAC, the secure desktop or another session. |

Treat lock, logoff, suspend, loss of operator UI, switch user, session disconnect, unsafe input desktop, lost trusted interface or expired lease as terminal. Revoke the guard immediately, close transport, discard queues and terminate any pending approval. Check desktop availability independently of UI events. On resume require a fresh start. Frames already delivered cannot be retracted. Measure p95 from the local stop signal to socket closure with a target under one second under load. Require zero newly authorized capture or input operations after gate closure.

## Protocol and host policy

| Boundary | Policy | Evidence required |
|---|---|---|
| Network | Bind one selected RFC 1918 IPv4 adapter, TCP 3390 by default. Require a trusted Private profile and a matching local address. Deny Public or unknown profiles. Prefer /32. Require an explicit warning for /24–/31. No automatic firewall changes or router mappings. | Test multi-adapter hosts, DHCP changes, VPN routes, network profile changes, firewall deny and wrong peer. A private IP alone is insufficient. |
| RDP | Preserve Hybrid or Hybrid Ex with CredSSP, TLS 1.2 minimum and 1.3 where supported. Reject security downgrades. Do not relax Windows restrictions on NTLM or credential delegation to make a test pass. | Document actual negotiated settings and compatibility on supported Windows builds. Test a client without NLA, wrong identity, expired grant and reconnect. |
| Host identity | Prefer a certificate for the exact DNS name or IP trusted by the client. For managed enrollment, protect the private key using a standard Windows key store or [user-scoped DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata). Check key access, expiry and renewal. | Confirm mstsc prompt timing and handling of wrong name, expired, changed and untrusted certificates. A self-signed fingerprint known only after delegation is insufficient for verified access. Keep that path lab-only unless pre-verification is demonstrated. Never install a trust root silently. |
| Channels | Allow only required display and input functions. Keep clipboard, drives, audio, printer, smart card, USB and arbitrary virtual channels disabled. | Confirm requested redirection has no effect, including after reactivation. Test absolute mouse, scroll, Unicode, key release and DPI in each role. |
| Admission | Start with one active session, two pending handshakes, a bounded queue, per-peer and global token buckets and 30 s handshake deadline. Trial five failed attempts per peer per minute and 20 globally. Use bounded backoff and aggregate denials. | Test ordinary retries, shared IPs, many sources and a slow client. Confirm bounded memory, no permanent account lockout and recovery within one refill period. Tune from data. |

## Diagnostics and release tests

Keep a bounded local event history for seven days at most, with an off switch and manual clear. Record time, random correlation ID, transition, effective role, reason code and coarse or pseudonymous peer. Show the full address only in the live panel by default. Export only on explicit action. Never capture passwords, delegated credentials, tokens, private keys, raw packet traces, key values, clipboard or screen pixels in diagnostics. Redact library errors before display or persistence. Treat local logs as troubleshooting data because a controlling guest may alter them.

- Unit-test transitions with fake time, mixed roles behind one address, case and domain ambiguity, duplicate approvals, revocation during authentication, timeout at the exact boundary and a crash before activation.
- Exercise the production admission and handler path with synthetic fixtures. Count frame deliveries and every input category. A denied, paused or pending session must have zero deliveries. View must have zero remote input calls.
- Run on two disposable Windows machines with a non-admin Home host and stock mstsc. Record OS builds, package hash, policy, actual results, stop latency, peak memory and CPU at 1080p and 4K. Test changes of resolution, sleep, lock, switch, disconnect and worker failure. Record only sanitized results.
- Fail the release if any unauthorized data or input is observed, trust cannot be verified for the stated profile, an old grant can be reused, or a terminal event allows automatic resume. Withdraw the affected build, stop hosts and rotate affected secrets. Revert only to a known verified release.

See the [rated evidence and platform references](REVIEW.md#how-to-weigh-the-sources) and [execution order](../PLAN.md).
