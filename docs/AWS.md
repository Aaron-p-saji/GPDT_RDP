# Optional AWS approval service

[Plan](../PLAN.md) · [Review](REVIEW.md) · [Local grant contract](ACCESS.md)

**Decision pending.** Keep LAN-only as the default. Consider AWS if several hosts need a central list of approved people, revocation and a shared decision log. No infrastructure is provisioned by this plan. This design requires the guest to have an existing private network path to the PC. An approval API cannot make an unreachable Windows PC accessible through NAT.

| Option | Guest experience | Recommendation |
|---|---|---|
| Direct LAN | Built-in mstsc and an independently delivered temporary credential | First release target. No cloud identity, cost or uptime dependency. |
| LAN plus AWS approvals | Browser approval flow, then the same mstsc connection | Optional pilot for managed groups after LAN controls pass. |
| Routed private access or a compatible RD Gateway | Requires a separately managed network or gateway, trust setup and routing | Separate architecture and licensing review. A gateway changes the observed peer address. Revisit IP policy before supporting it. |
| AWS Systems Manager port forwarding | Requires managed-node setup and the [local CLI plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-sessions-start.html) for the CLI workflow | Exclude from the install-free client path. Never open public TCP 3389 or 3390. |

## Trust boundaries

```mermaid
flowchart TB
  subgraph LAN[Private network]
    C[Windows mstsc] <-->|RDP over TCP with TLS and CredSSP| H[GPDT host]
    O[Local operator] -->|Final approval or immediate stop| H
  end
  subgraph AWS[One AWS Region]
    I[Cognito user pool]
    A[Browser HTTP API] --> L[Request and approval Lambda]
    D[Device HTTP API] --> M[Host and lease Lambda]
    L --> T[(DynamoDB grants and audit)]
    M --> T
    L --> W[CloudWatch redacted metrics]
    M --> W
  end
  B[Guest or approver browser] -->|Sign in with MFA| I
  B -->|HTTPS access token| A
  H -->|Outbound HTTPS with device mTLS| D
```

The desktop never traverses the APIs. Cloud services receive request metadata and authentication for the portal and host only. Exclude RDP passwords, private keys, desktop frames, clipboard, raw input and full LAN addresses from application records. Provider network logs may still contain public IP addresses. Document that boundary and retention before enrollment.

## Identity and enrollment

- **People.** Use an invitation-only Cognito pool, a browser public client and authorization code flow with PKCE S256. Enforce exact HTTPS redirect URIs, state and nonce validation. Use a minimal portal with a restrictive content security policy, short in-memory sessions and no third-party scripts. No tokens in URLs, local storage or logs. Require MFA and verified enrollment plus a fresh subsequent login before granting access. [Cognito can issue tokens on first sign-in](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa.html). Block first-login, recovery and reset states until enrollment and fresh authentication are verifiable. A token alone does not establish MFA strength.
- **Browser API.** Require an [HTTP API JWT authorizer](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-jwt-authorizer.html) with exact issuer, audience or client ID and one specific scope per route. Check the [access token](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-access-token.html) type, expected client, freshness, current membership and resource ownership in Lambda. Key users by issuer and subject. Ignore caller-supplied owner or tenant fields. Separate requester, approver and administrator roles. Deny self-approval. See [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) and [Cognito authorization endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/authorization-endpoint.html).
- **Hosts.** Pilot only with an approved device certificate issuer. Generate a dedicated device key on the PC, preferably non-exportable. An administrator verifies the CSR fingerprint out of band, maps its certificate to a tenant and random host ID, then activates it. Use a separate Regional [mTLS custom domain](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-mutual-tls.html), ACM server certificate, versioned private S3 trust store and disabled default execute-api endpoint. Verify certificate identity from the trusted gateway context against the active registry on every operation. Enforce app-level revocation, reject unregistered certificates and test rollover with bounded overlap. No embedded AWS access keys. Never reuse the RDP key.
- **Backend.** Separate API integrations and [least-privilege execution roles](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html) by operation. Limit invoke sources, table actions and log groups. Use encryption at rest, infrastructure as code, reviewed changes and separate development and production accounts. Use short-lived deployment credentials. Reject requests if authoritative membership or certificate status is unavailable.

## Request through disconnect

1. **Request.** The signed-in guest selects a host alias and View or Control. The service generates an opaque request ID. It checks membership and stores state REQUESTED with expiry and revision. The ID is a lookup key with no authorization power.
2. **Approve.** An independent approver checks the person, target and role. Approval may reduce permission. The host polls for its own approvals only while explicitly armed. The operator verifies the named person and expected peer, then issues a local credential through an authenticated private channel. Link the local grant to the request ID and revision. Its deadline cannot exceed the cloud approval deadline.
3. **Authenticate.** The guest connects directly. Apply every [LAN check](ACCESS.md), including the actual socket IP and local consent. Browser identity is not cryptographically bound to mstsc. A forwarded credential remains a risk. Require separate human confirmation or decline high-assurance use cases.
4. **Claim.** After local reservation and consent, the device requests one atomic claim. The service rechecks tenant, host, requester, approver, revision, expiry and effective role. Commit one claim and audit record. Install live handlers only on confirmed success and a final local check. If the outcome is unknown, do not share. Recover the same claim only for the same live reservation or burn the grant.
5. **Renew or end.** Renew every 10 s against a 30 s lease. Never extend past the absolute session deadline. Subtract elapsed request time using a monotonic clock and reject late, stale or reordered responses. Refuse admission while offline. A cloud revoke takes effect on the next successful check or by lease expiry, up to 30 s under the proposed policy. A local revoke acts immediately without waiting for AWS. After expiry close the stream and invalidate the local grant. No automatic failover to LAN-only mode.
6. **Close.** Report a terminal reason on a best-effort basis. Reconcile abandoned leases independently. A restarted host invalidates all local reservations and cannot consume a spent request. Restoring a database backup requires invalidating outstanding grants and revalidating hosts before reopening.

### API and persistence contract

| Caller | Proposed route | Authorization and result |
|---|---|---|
| Requester | POST /requests, GET /requests/{id} | Request for permitted host or read own state. Return no secret. |
| Approver | POST /requests/{id}/decision | Require fresh authentication and pending revision. Record approved maximum role or terminal denial. |
| Owner or authorized operator | POST /requests/{id}/revoke | Idempotent terminal write. Invalidate pending approval or block renewal. |
| Registered host | GET /approvals, POST /requests/{id}/claim | Same device and tenant only. Require scoped idempotency ID, expected version and approved role. |
| Registered host | POST /sessions/{id}/renew or /close | Require exact active claim, device, generation and increasing renewal sequence. Never reopen a terminal record. |

Partition records by tenant and resource identity. Keep issuer/subject identifiers, device ID, maximum role, grant state, revision, claim and lease IDs, issuance, redeem-by, absolute end, lease deadline and a separate cleanup timestamp. Use server time for all authorization conditions. A pending request may live 10 minutes and an approval 5 minutes. After claim, use the session deadline and lease, not the approval window. All durations are proposed pilot settings.

Use [DynamoDB transactions](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html) with a conditional update on the grant, conditions on distinct membership and host rows, and a unique audit insert. A stale list or index result can never authorize a claim. Require a unique tenant/host/operation/idempotency tuple and a matching request digest on retries. Conflict means deny. Do not apply both ConditionCheck and Update to the same item in one transaction. [TTL deletes asynchronously](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/TTL.html), so test expiry in every decision even when a record still exists. Keep spent records through the replay window. Proposed retention is 24 hours after closure for request details and 30 days for restricted, pseudonymous audit events. Document backup and deletion lag.

## Pilot conditions, costs and rollback

- Test cross-tenant reads and writes, wrong client or scope, stale membership, first login, revoked device, stale approvals, duplicate claims, partial failures, delayed renewal, provider outage, clock changes and restore. Require one winner under concurrent claims, no unauthorized frames and a measured maximum lease cutoff. Validate that revoked privileges cannot survive role changes.
- Use [API throttling](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-throttling.html) plus per-user/device quotas, bounded polling with jitter, Lambda concurrency limits and alarms on denial spikes, stale leases and errors. Gateway throttles are best effort. Restrict [access logs](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-logging.html) to route, status, timing and a correlation ID. Test redaction across errors and observability exports.
- **Capacity example.** At 100 armed hosts × 8 hours/day × 22 days × 120 polls/hour, 30-second polling generates 2,112,000 requests/month before retries. A 30-minute session adds about 180 renewals at 10-second intervals if held for the full duration. Stop polling while disarmed. Price [API requests](https://aws.amazon.com/api-gateway/pricing/), Lambda duration, database reads/writes and transactions, user pool tier and MFA, certificate issuance, storage, backups and logs for the selected region. No dollar estimate until region and workload are known.
- Set a named cost owner and monthly ceiling before a pilot. [AWS Budgets alerts can lag](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html). Enforce quotas separately. To withdraw, deny new claims and renewals, revoke device registration, confirm leases lapse, stop hosts locally, preserve required audit records and remove infrastructure through reviewed change control. Re-enable local hosting only by explicit operator choice under local policy.
