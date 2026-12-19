# Security review of the Windows host

Reviewed 14 December 2026 against [a5b4aad](https://github.com/Aaron-p-saji/GPDT_RDP/tree/a5b4aadf62f265f71ad63b7cc74778441870b38c). [Implementation plan](../PLAN.md) · [Proposed access flow](ACCESS.md) · [Optional AWS design](AWS.md)

**Keep this alpha on a trusted test LAN.** The biggest decision is who may operate the signed-in Windows account. TLS protects traffic, but anyone given control can use ordinary apps with that account's privileges. Even view-only access can disclose documents, messages and notifications. A guest name identifies a credential holder. It does not create a Windows account or isolate their actions.

## What ships today

There is no cloud service, ticket database, AWS resource definition or portal in the reviewed tree. This review did not inventory a separate AWS account. The only runtime server is a Rust process on the PC. A “ticket” in the proposed design means a single-use access grant. GitHub issues track engineering work.

```mermaid
sequenceDiagram
    participant O as Local operator
    participant U as Win32 panel
    participant H as Tokio host
    participant R as IronRDP
    participant C as RDP client
    O->>U: Add guest name, password and IP range
    O->>U: Start with one control setting for all guests
    U->>H: Copy guest list, bind private IPv4 and create certificate
    H-->>U: Address and SHA-256 fingerprint
    C->>H: TCP connection, default port 3390
    H->>H: Filter credentials by socket peer IP
    alt No matching guest
        H-->>C: Close connection
    else Candidate credentials exist
        H->>R: Configure Hybrid security and matching credential list
        C->>R: RDP negotiation, TLS and CredSSP
        alt Handshake and finalization succeed
            R-->>C: Primary desktop frames via GDI
            C->>R: Optional input to signed-in desktop
        else Authentication fails
            R-->>C: End connection
        end
    end
    H->>H: Continue listening with same guest list
    O->>U: Stop sharing
    U->>H: Cancel host and wait for worker exit
    U->>U: Clear guests and fingerprint
```

The UI also requests Stop on lock and console or remote disconnect. An unexpected worker exit clears the list when the UI observes it. A successful guest disconnect alone leaves access available.

## Priorities and evidence

P0 blocks expanding use beyond the lab. P1 blocks a stable LAN release. P2 is conditional on opting into cloud coordination. These are engineering priorities based on potential harm and current exposure, not measured incident rates or CVSS scores.

| Priority | Observed behavior and source | Consequence | Required change and proof |
|---|---|---|---|
| P0 | [One control flag](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/ui.rs#L110-L145) reaches [both input paths](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/desktop.rs#L136-L247). | A trusted viewer could receive the same control as a helper. | Bind role to the authenticated guest. Prove mixed roles on the same IP remain separate, including after reconnect. |
| P0 | [Guest list and accept loop](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/main.rs#L29-L73) keep reusable passwords. [Stop](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/ui.rs#L60-L78) clears the entire run. | No expiry, single-use rule or independent live revocation. | Issue short-lived grants, require approval and revoke individual pending or active grants. Test race, expiry and terminal states. |
| P0 | [Session start](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/main.rs#L145-L155) proceeds after handshake without a local per-session decision. [Lock handling](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/ui.rs#L194-L215) depends on UI messages. | The operator may share before confirming who connected. A blocked UI can delay shutdown. | Gate capture and input in the worker. Measure Stop, lock, session switch and failure behavior on Windows. |
| P0 | [Fresh self-signed certificate](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/main.rs#L79-L114) and manual comparison on every run. | A warning can become routine. The current automated client ignores trust errors. | Prove endpoint verification before use with stock mstsc, including mismatches. Provide a managed trust option. |
| P0 | [Loopback fixture](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/tests.rs#L33-L104) uses dummy display and input. | It cannot establish Windows compatibility or actual input isolation. | Complete the two-PC release matrix and record sanitized evidence. |
| P1 | [Single accept loop](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/main.rs#L125-L164) has a 45 s outer handshake timeout and a 1 s pause after handled connections. | An eligible peer can occupy the only slot. A private address does not establish the network profile. | Bound admission, inspect the selected adapter/profile and measure recovery under load. |
| P1 | [Password fields and clones](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/ui.rs#L80-L144), [credential copies](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/main.rs#L63-L73), transient status and discarded session result. | Excess secret lifetime and little evidence for diagnosis. | Minimize copies, record redacted decisions and verify retention and cleanup. |
| P1 | [Full-frame capture](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/desktop.rs#L59-L135) runs on the worker. [Input injection](https://github.com/Aaron-p-saji/GPDT_RDP/blob/a5b4aad/src/desktop.rs#L149-L155) ignores the system return count. | CPU pressure may hurt stop latency. Input failure can be silent. | Measure latency and memory on real machines. Report failure without logging keys or attempting elevation. |
| P1 | [Alpha distribution](https://github.com/Aaron-p-saji/GPDT_RDP/releases/tag/v0.1.0-alpha.1) is unsigned. | A hash from the same channel does not establish publisher identity. | Verify signed builds, dependency checks, provenance and rollback before stable distribution. |
| P2 | Adding a cloud authority would introduce a second trust boundary. | Stale grants, cross-account mistakes or provider outages could undermine a local decision. | Require independent local approval and short online leases. Demonstrate tenant isolation, revocation and outage handling before any pilot. |

## Verification record

Rechecked the locked code on Linux on the review date. Three portable tests passed for invalid inputs, overlapping source ranges and certificate rotation. Three separate FreeRDP 3.15.0 loopback runs passed with the ignored fixture enabled individually.

| Trial | Observation | Limit |
|---|---|---|
| Valid guest, NLA | Client displayed the synthetic green frame. A sampled pixel was RGB 89, 179, 59. | Test client skipped certificate verification. No physical screen, Windows UI or production peer filter. |
| Wrong password | Fixture observed the expected LogonDenied outcome. | One credential set and one client implementation. |
| TLS without NLA | Fixture observed a security protocol mismatch. | Does not cover every negotiation or reconnect path. |

Reproduction instructions are in the [README](https://github.com/Aaron-p-saji/GPDT_RDP/blob/9e89afc/README.md#build-and-verify). The two denial cases must set GPDT_EXPECT_DENIAL separately. Leave it unset for the successful run. These checks do not exercise AWS, certify Windows behavior or constitute a penetration test. The compiler also warned about the selected ring provider's lack of post-quantum support. Track provider maintenance and compatibility separately from urgent access controls.

## How to weigh the sources

| Rating | Evidence | Appropriate use |
|---|---|---|
| A · direct | Linked commit, locked dependency source and bounded test observations above | High confidence about this revision and tested paths only. |
| A · authoritative | Microsoft platform specifications, IETF standards and AWS service documentation linked below and in each design | Strong evidence about supported interfaces and documented limits. Integration still needs tests. |
| B · guidance | NIST guidance applied by analogy, OWASP checklists and vendor implementation advice | Helps choose controls. Does not establish compliance or guarantee product safety. |
| C · proposal | Risk ordering, default durations, workload estimates and delivery effort in this plan | Engineering judgment pending measurements and operator feedback. |

### Primary references and decisions

- Microsoft [Windows host editions](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access), [mstsc syntax](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/mstsc) and [MS-RDPBCGR](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/) establish the distinction between a Home client and this independent server. Keep the standard client and a direct TCP endpoint.
- Microsoft [CredSSP](https://learn.microsoft.com/en-us/windows/win32/secauthn/credential-security-support-provider) describes credential delegation. Never reuse the operator's Windows password. [RFC 9325 §3](https://www.rfc-editor.org/rfc/rfc9325.html#section-3) informs the TLS baseline.
- IronRDP 0.14.0 [credential list](https://docs.rs/ironrdp-server/0.14.0/ironrdp_server/struct.RdpServer.html#method.set_credential_list), [credential origin](https://docs.rs/ironrdp-server/0.14.0/ironrdp_server/enum.CredentialOrigin.html) and [connection binder](https://docs.rs/ironrdp-server/0.14.0/ironrdp_server/trait.ConnectionBinder.html) define the integration points and the limits of changing credentials on a running session.
- Microsoft [SendInput](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput) documents privilege restrictions. [Session events](https://learn.microsoft.com/en-us/windows/win32/termserv/wm-wtssession-change), [firewall profiles](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/) and [firewall rules](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules) inform local stop and network policy.
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) informs throttling and session lifetimes. [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) informs redaction.
- [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool), [GitHub attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations) and [cargo-audit](https://docs.rs/crate/cargo-audit/latest) inform independent publisher, build and dependency checks.
