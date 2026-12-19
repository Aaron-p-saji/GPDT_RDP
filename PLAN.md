# GPDT RDP security implementation plan

> **Implementation update** · v0.2.0-alpha.1 implements the initial LAN ticket, role, consent and certificate paths. See [current test results](docs/RESULTS.md). Native acceptance remains open. The estimates below describe the original scope.

**14 December 2026 · proposed work** · [GitHub tracker #1](https://github.com/Aaron-p-saji/GPDT_RDP/issues/1)

Keep the direct mstsc connection and finish the LAN host first. **The next milestone is a verified Windows session where one guest can view, another can control, and the operator can revoke either without restarting the host.** No AWS dependency is needed for that milestone.

| Question | Where to look |
|---|---|
| What does the alpha actually do, and what did we test? | [Current architecture, risk priorities and rated sources](docs/REVIEW.md) |
| How will a ticket work with a standard RDP client? | [Consent, identity, expiry, protocol and desktop controls](docs/ACCESS.md) |
| When would AWS be justified, and what would it store? | [Optional AWS architecture, API contract, cost model and rollback](docs/AWS.md) |

## Decisions

1. **Keep the current session model.** The app shares a logged-in desktop. Windows Home has no built-in RDP host. Separate interactive accounts, unattended logon and elevation remain outside scope. A stable release requires a review of applicable licensing and supported Windows editions.
2. **Authorize each session.** A host-side ticket ties a temporary credential to a maximum role, peer, lifetime and one connection. A matching address alone never grants a role. A guest disconnect consumes the ticket. View is the default. Grant Control only to someone trusted with the full account.
3. **Keep the network private.** No public RDP endpoints, protocol downgrades or surprise firewall changes. Optional AWS coordination uses outbound HTTPS and a browser. Screen data and RDP credentials stay off the service.
4. **Separate evidence from plans.** The original v0.1 alpha already has IP filtering, Hybrid security, GDI capture and optional input. The following phases describe the initial plan. See the linked issues for remaining work. No cloud resources are required to evaluate this design.

## Delivery order

| Issue | Priority | Deliverable | Suggested lead | Person-days | Depends on |
|---|---|---|---|---:|---|
| [#2](https://github.com/Aaron-p-saji/GPDT_RDP/issues/2) | P0 | Verify stock mstsc on Windows 11 Home and record a baseline | Windows QA | 2–3 | Start now |
| [#3](https://github.com/Aaron-p-saji/GPDT_RDP/issues/3) | P0 | Bind permissions to the authenticated guest before sharing | RDP | 3–5 | Start now |
| [#4](https://github.com/Aaron-p-saji/GPDT_RDP/issues/4) | P0 | Issue short-lived, single-use LAN access grants | Core | 3–5 | #3 |
| [#5](https://github.com/Aaron-p-saji/GPDT_RDP/issues/5) | P0 | Require operator consent and terminate revoked sessions | Windows | 4–6 | #3, #4 |
| [#6](https://github.com/Aaron-p-saji/GPDT_RDP/issues/6) | P0 | Verify server identity and lock down RDP negotiation | RDP | 2–4 | #2 |
| [#7](https://github.com/Aaron-p-saji/GPDT_RDP/issues/7) | P1 | Enforce network profile and bound connection admission | Networking | 2–4 | #3 |
| [#8](https://github.com/Aaron-p-saji/GPDT_RDP/issues/8) | P1 | Minimize credential exposure and add redacted audit events | Core | 2–3 | #4 |
| [#9](https://github.com/Aaron-p-saji/GPDT_RDP/issues/9) | P1 | Gate stable builds on Windows tests, signing and provenance | Release | 3–5 | #2, #5, #6, #7, #8 |
| [#10](https://github.com/Aaron-p-saji/GPDT_RDP/issues/10) | P2 | Decide whether to pilot optional AWS approvals | Architecture | 1–2 | #9 |
| [#11](https://github.com/Aaron-p-saji/GPDT_RDP/issues/11) | P2 | Prototype authenticated host enrollment and approval APIs | Cloud | 4–7 | #10 |
| [#12](https://github.com/Aaron-p-saji/GPDT_RDP/issues/12) | P2 | Prove atomic cloud claims, lease expiry and recovery | Cloud and Windows | 5–8 | #11, #5 |

These are rough engineering estimates for a team familiar with Rust, Windows and AWS. They exclude procurement, access to test devices, signing identity enrollment, legal review and independent assessment. The eight LAN items total **21–35 person-days**. The optional cloud decision and pilot add **10–17 person-days**. The issues contain testable completion criteria. Estimates are effort, not calendar commitments.

## Release decisions

| Stage | Evidence needed to proceed | If a check fails |
|---|---|---|
| Baseline | Start #2 and #3 in parallel. Capture a two-PC Windows record, observed mstsc negotiation, current behavior and failures. | Keep alpha lab-only. Address Windows compatibility before promising support. |
| P0 attended pilot | Close #2–#6. Prove the correct authenticated identity, explicit consent, one-use claim and fail-closed termination. Verify the server identity before using sensitive credentials. | Block wider distribution. Do not bypass trust checks to pass a test. |
| P1 stable LAN candidate | Close #7–#9. Rerun Windows tests on signed artifacts. Review resource measurements, privacy, dependency findings, licensing and independent security feedback. | Keep the prerelease designation. Withdraw affected binaries if confidentiality or authorization fails. |
| P2 optional cloud pilot | Record the decision in #10. Only proceed with #11–#12 if there is a real multi-host requirement, approved budget, operator and device trust plan. | Close deferred work as unplanned if declined. The LAN-only product remains independent. |

## Evidence to attach to each change

Use a sanitized record with commit, artifact SHA-256, client and host builds, policy, test case, expected outcome, observed outcome, timing, result and follow-up issue. Report exact denied operations, revocation latency and whether the port closed on Stop. Never attach real desktop screenshots, credential material, raw traces or personal data to public issues.

A release owner should be able to trace each security claim to a test on the specific binary, reproduce a denial case and withdraw that build. This plan does not change the running alpha or certify it for production.
