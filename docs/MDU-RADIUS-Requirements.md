# Mango Cloud MDU — RADIUS Requirements Specification

**Version:** 0.1  |  **Status:** For engineering review  
**Target repository:** `routerarchitects/rdcore`
**Design baseline:** Mango Cloud MDU – Subscriber Lifecycle and Network Activation Design Specification v0.2 (27 November 2026)

## 1. Purpose and scope

Provide direct credential management integration for MDU and RADIUS authentication/VLAN assignment for APs. This follows the agreed direct API approach, not Kafka-based credential provisioning.

This document specifies required behavior, not verified existing functionality. New API paths, schemas and event names are proposed unless identified as existing in the baseline. Implementation details remain subject to contract finalization.

## 2. Functional requirements

### Credential provisioning

- **MDU-RAD-01:** Expose one authenticated idempotent create/ensure-active operation for an occupancy-associated private PPSK and existing apartment VLAN. MDU invokes it only after actual application of the required authorized gateway policy and immediate authorization/isolation revalidation. No mandatory disabled-credential preparation or separate enablement call. Reuse the existing `permanent_users.active` mechanism where sufficient for credential authorization/revocation. Atomically persist credential creation/activation, VLAN mapping and the durable successful operation outcome/evidence in one local database transaction. Validate existing management capabilities and extend only where required.
- **MDU-RAD-02:** Require MDU-owned immutable occupancyId and accessGeneration for create/ensure-active, replacement and revocation. Persist the latest applicable MDU-issued occupancyId/accessGeneration and authorization state as a durable fence independent of credential existence, and credential state across restart; serialize fence validation and credential mutation atomically, including concurrent creation and revocation when no row exists; persist terminal REVOKED even if no PPSK exists, never reopen revoked occupancy even with a higher generation, never allocate accessGeneration locally, and atomically reject stale/revoked/replaced-occupancy mutations across replicas/restarts. Bind each stable operationId to its immutable authorization/request intent; reject conflicting reuse and serialize concurrent duplicate or distinct initial creation requests for the same occupancy so at most one usable initial credential is established. Completed replay returns the original outcome and separate current credential/fence status without mutation or reactivation, even after expiry or revocation; uncertain outcomes reconcile the original credential, never create a duplicate.
- **MDU-RAD-03:** Do not create a private PPSK merely on registration, pending payment, gateway submission or unconfirmed application. Require authenticated MDU authorization with stable operationId, occupancyId/accessGeneration, existing VLAN, original effective Billing resourceVersion and accessValidUntil, and actual applied gateway-policy/authorization evidence correlation. Enforce the original creation deadline at the mutation boundary using reliable authoritative time; reject new creation at or after accessValidUntil, invalid time or stale/revoked/superseded authorization known at that boundary. Do not rely solely on MDU pre-checks or a creation timestamp. Coordinate propagation/fencing of superseding effective authorization and reconcile uncertain in-flight effects; do not query Billing directly or extend the deadline. Disabled/revoked credentials must not authenticate or return private VLAN attributes, and default/shared PPSK fallback must never grant unauthorized private VLAN access. Gateway forwarding restrictions are insufficient Layer 2 isolation.

### Authentication and lifecycle

- **MDU-RAD-04:** Support AP RADIUS authentication and return authorized VLAN mapping for a valid private PPSK. The initial credential creation authorization deadline is enforced for the initial mutation, not as a recurring PPSK authentication expiry. Do not manage commercial plans, bandwidth, grace calculation or internet forwarding/deadline enforcement; OLG enforces internet access independently.
- **MDU-RAD-05:** Successful authorized PPSK creation/activation establishes the initial private LAN authorization milestone; MDU workflow COMPLETED records historical provisioning success, not an independent access grant. Retain the same credential during ordinary renewal, plan change, suspension, internet expiry and reactivation of still-authorized occupancy, including when MDU recovers a proven authorized pre-expiry creation after losing its response. Retain after termination only while occupancy and independent LAN policy permit. No new credential operation for ordinary post-provisioning commercial changes. Expiry before authorized creation grants no initial LAN; unauthorized/post-deadline or unverifiable creation requires fail-closed corrective credential/session enforcement, not retention based solely on existence. Occupancy revocation always overrides the milestone. Gateway controls internet forwarding independently.
- **MDU-RAD-06:** Own the single asynchronous Wi-Fi revocation workflow. Support authenticated idempotent revocation and authorized replacement using occupancyId/accessGeneration and stable operation correlation. On occupancy invalidation, atomically persist the terminal REVOKED fence and revoke any existing credential even when no credential row exists; reject delayed create/ensure-active or replacement for revoked occupancy at the mutation boundary across replicas/restarts. Reconcile uncertain in-flight effects; absence alone is insufficient without persisted fence and authoritative absence of credentials or uncertain-creation reconciliation. Acknowledge fence persistence separately from mandatory revocation completion; MDU invalidation and RADIUS persistence are separate local transactions. For corrective revocation of an unauthorized credential while occupancy remains eligible, fence the invalid credential/operation intent and disable any matching credential without marking the occupancy terminally revoked; permit a later newly authorized initial mutation only after mandatory revocation completion (durable fence and confirmed credential disablement or authoritative absence), without duplicate usable credentials. RADIUSDesk identifies disconnect targets solely from successful PPSK authentication events (`mdu_ppsk_auth_events`); accounting (`radacct`) is supplementary diagnostic information only, not a discovery or completion prerequisite. Map NAS identity using the existing NAT handling, OWPROV, hostapd, and direct RADIUS routing, issue targeted Disconnect-Requests (RFC 5176) or configured delivery commands, and run best-effort bounded retries for unresolved cleanup targets. Wi-Fi disconnect delivery and session termination verification are best effort: `aggregateStatus=COMPLETED`, `executionStatus=SUCCEEDED`, and `evidenceValid=true` represent mandatory revocation completion (durable fence and confirmed credential disablement or authoritative absence), not confirmed Wi-Fi or Layer 2 isolation. Failed, skipped, or pending optional Wi-Fi cleanup must not block fresh authorized provisioning. Preserve replacement and unrelated sessions by skipping unsafe/ambiguous disconnects. Disconnect-ACK, queue/API acceptance, or mandatory completion alone is not proof of Wi-Fi isolation; retain AX835/OpenWiFi production validation requirements for disconnect targeting, PPSK/PMK caching, roaming, NAT routing, and Layer 2 isolation.
- **MDU-RAD-07:** Expose authenticated read-only operation status/reconciliation keyed by the original operationId, including after creation authorization expiry or occupancy revocation. Return the durable original outcome, safe credential reference, immutable authorization binding/evidence (including authoritative mutation/commit time, effective commercial version/deadline, occupancy fence, VLAN and gateway-policy correlation) and separately current credential/fence status. Distinguish authoritative absence, pending/unknown, success and definitive failure; missing or ambiguous evidence is not proof of success or absence. Status must never create/reactivate a credential or expose plaintext PPSK. MDU reconciles original creation via REST; no separate RADIUS creation reconciliation worker is mandated when credential mutation and operation outcome are atomic. Do not generate another PPSK while the original operation can still succeed; after definitive absence/failure and any required correction, a new authorized operation may proceed only with fresh immutable authorization intent and no duplicate usable credential. For unverified/unauthorized possible access, support fail-closed corrective revocation/disablement and applicable session enforcement with authoritative status; never claim denial before confirmation. Do not log or publish plaintext PPSKs.

### Reliability and security

- **MDU-RAD-08:** Require scoped service authentication and secure transport for management API. Protect credentials in persistence and restrict retrieval to authorized operations.
- **MDU-RAD-09:** Preserve idempotency/operation records, original authorization binding and authoritative outcome, occupancyId/accessGeneration and terminal authorization-state fences independent of credential rows, active/inactive credential state, and asynchronous revocation execution/confirmation records across restart. Enforce fencing and deadline at each applicable mutation, reject conflicting/stale requests, and report temporary/permanent failures and uncertain mandatory revocation to MDU. Separate mandatory revocation retries from optional best-effort Wi-Fi cleanup retries: recover unresolved mandatory work using original correlation, persist phase independently of executionStatus, resume unresolved work on restart or authorized manual retry, and continue independent bounded cleanup retries without reopening a completed mandatory revocation. Manual retry preserves original scope and fences (and returns the existing successful result when mandatory revocation is already COMPLETED with `evidenceValid=true`). Fence late results using durable worker claims. Do not rely solely on upstream pre-checks and avoid direct dependency on Billing or Lago. Retain operation evidence and fences for the required recovery and stale-request lifetime; finalize retention without permitting revoked occupancy resurrection.

## 3. Interfaces and communication

| Interface | Requirement |
| --- | --- |
| MDU → RADIUS | Authenticated REST: create/ensure-active, read-only original operation status, asynchronous revoke initiation/status and authorized replace. Every occupancy-specific mutation carries occupancyId/accessGeneration and stable operation correlation. Revocation status confirms durable fence separately from absence/enforcement; corrective revocation scopes the invalid credential/operation where occupancy is still authorized. No mandatory Kafka integration. |
| AP ↔ RADIUS | Authentication/VLAN assignment, session/accounting records, targeted disconnect and actual enforcement confirmation; cache/roaming enforcement and historical AP coverage only as needed to prevent bypass. Validate mechanisms and transport. |
| RADIUS → MDU | REST responses/status expose original credential operation evidence and separate current credential status, or aggregate Wi-Fi revocation enforcement/absence, fence confirmation and pending/failure status; detailed diagnostics on demand. MDU does not duplicate per-client/per-AP execution state. |
| RADIUS → OWPROV (conditional) | Authoritative infrastructure/AP topology or endpoint information only if necessary to establish enforcement coverage; no mandatory lookup or second Wi-Fi revocation workflow. |

### Proposed initial credential API contract

| Operation | Required semantics |
| --- | --- |
| `POST /api/v1/ppsk/ensure-active` | Accept stable operationId, occupancyId/accessGeneration, VLAN, original effective resourceVersion/accessValidUntil and applied-policy authorization correlation; authenticate, validate fence/deadline and immutable intent, atomically persist one credential and outcome; replay returns original outcome plus current status without mutation. |
| `GET /api/v1/ppsk/operations/{operationId}` | Authenticated read-only lookup of original operation outcome/evidence and current credential/fence status, available after expiry/revocation. No secret disclosure or mutation. |

Logical outcome distinctions: authoritative absence, pending/unknown, succeeded and definitive failure. Exact routes, schemas, error codes and secure retrieval/generation details are proposed or TBD. Revocation initiation/status uses stable operation references, independent asynchronous execution and authoritative aggregate confirmation as defined in the revocation REST contract below; exact routes remain proposed.

### Initial provisioning state transitions (Finding 23)

The logical initial credential lifecycle is occupancy-scoped. It describes authorization, not a mandatory new database enum or asynchronous provisioning workflow. Reuse existing active/inactive credential storage with the independent durable occupancy fence. MDU owns gateway-first activation orchestration; RADIUSDesk owns the local atomic credential mutation and operation result.

| Current state | Input / guard | Next state | Required effect |
| --- | --- | --- | --- |
| ABSENT | Registration, payment pending, gateway submission/failure or unconfirmed gateway application | ABSENT | No private PPSK creation. MDU does not invoke ensure-active. |
| ABSENT | Authenticated ensure-active with confirmed applied gateway policy, current MDU authorization, verified isolation, valid original deadline and current occupancy fence | ACTIVE | Atomically establish one usable credential, existing VLAN binding and successful immutable operation evidence. |
| ABSENT | Rejected authorization, expired deadline or definitive failure without effects | ABSENT | No usable credential or private VLAN authorization. |
| ACTIVE | Matching completed operation replay | ACTIVE (if still authorized) | Return original outcome and separate current status; no new credential or enablement. |
| ACTIVE | Distinct initial request for the same occupancy | ACTIVE | Serialize with original creation; do not rotate, change VLAN or create another key. Return an existing-credential outcome only if intent is compatible and original authorized binding can be established; otherwise reject conflict. |
| ABSENT or ACTIVE | Terminal occupancy revocation | REVOKED | Persist terminal fence and disable any credential atomically; session enforcement is tracked separately by the revocation workflow. |
| REVOKED | Delayed/new ensure-active, including higher generation | REVOKED | Reject mutation; matching historical replay is read-only and reports current revocation separately. |

An unknown operation result is not a credential lifecycle state. If the response is lost or a process restarts before outcome is known, MDU queries or replays the same operationId and immutable intent. A crash before transaction commit cannot leave a usable credential without its success evidence; a crash after commit returns the same durable result. Never create a second key to recover an uncertain outcome. Corrective disablement of unauthorized effects while occupancy remains eligible is distinct from terminal revocation (MDU-RAD-06/07).

#### Operation result and retry contract

| Logical result | Required MDU/RADIUSDesk behavior |
| --- | --- |
| SUCCEEDED | Return stable credential reference and original authorization/commit evidence, with current credential/fence status separately. Historical success is not a new authorization grant. |
| PENDING / UNKNOWN | Retain original correlation; read-only lookup or identical retry may reconcile it. Do not declare activation complete or start a competing creation. |
| DEFINITIVE_FAILURE | Return definitive failure evidence only when unresolved effects cannot later become usable; retry under the same intent only when explicitly safe, or use a fresh authorized intent after definitive resolution and any required correction. |
| AUTHORITATIVE_ABSENCE | Confirm absence and that original work cannot subsequently commit before allowing a new operation. A missing status record alone is insufficient. |
| CONFLICT / REJECTED | Reject changed intent under the same operationId, stale or terminally revoked mutation, or incompatible distinct initial request. Do not overwrite original outcome. |

These names are logical result categories, not finalized wire enums. Authenticate and scope every request, including replay, before returning evidence. Check completed matching replay before applying mutation-only deadline/fence guards, but never return a historical result as current permission or disclose plaintext through status. Gateway submission/acknowledgment alone is not actual application confirmation. Before initial provisioning or replacement, MDU must verify current authorization, mandatory gateway policy, isolation of all alternative private network access paths (including default/shared fallback and prior occupancy), terminal occupancy/stale-intent guards, and mandatory prior revocation completion (durable fence and confirmed credential disablement or authoritative absence). Failed, skipped, or pending optional Wi-Fi disconnect cleanup must not block fresh authorized provisioning. No separate prepare-disabled or enable operation is required.

### Partial initial activation expiry

| Evidence | Required behavior |
| --- | --- |
| Authorized creation committed before deadline and any applicable superseding invalidation | Return original successful evidence on lookup/replay. Preserve the same currently authorized credential/LAN despite commercial internet expiry or lost response; MDU validates historical gateway confirmation and current occupancy/LAN/isolation before completing activation history. |
| Confirmed absence or definitive failure without effects | No initial LAN; reject new mutation under expired authorization. Fresh authorized intent may proceed only after original outcome is definitively resolved (durable fence and authoritative absence) and MDU confirms current gateway policy/isolation. |
| Pending/unknown or inconsistent outcome | Do not claim success or absence, do not disclose credential or generate another; support MDU reconciliation and fail-closed corrective enforcement if unauthorized access may exist. |
| Unauthorized/post-deadline creation or occupancy invalidation | Reject new mutation or revoke/disable invalid credential and dispatch best-effort session disconnect; report mandatory revocation and cleanup outcomes separately. Terminal occupancy revocation cannot be reversed. |

Internet readiness and deadline enforcement are outside RADIUSDesk; historical successful creation cannot restore expired internet. No direct Billing dependency. The PPSK generation owner, secret representation and secure retrieval contract must be finalized; no specific generation algorithm is mandated.

### Durable asynchronous execution model (Finding 24)

Maintain the business phase and execution status as independent durable fields for asynchronous Wi-Fi revocation. Phase identifies the unresolved business step; executionStatus identifies whether that step is eligible, running, waiting, retryable, failed or complete. Initial PPSK creation remains the atomic operation defined above and does not require this asynchronous FSM.

The revocation phase sequence is PENDING → REVOKING_CREDENTIAL → REVOKING_SESSIONS → COMPLETED. Phase advancement requires durable confirmation of the preceding step; retry, waiting, failure and worker recovery do not reset phase or discard confirmed work. `phase=COMPLETED`, `executionStatus=SUCCEEDED`, `aggregateStatus=COMPLETED`, and `evidenceValid=true` represent **mandatory revocation completion** (durable fence and confirmed credential disablement or authoritative absence), not confirmed Wi-Fi or Layer 2 isolation. Optional Wi-Fi disconnect cleanup runs on a best-effort basis and continues bounded retries independently without reopening a completed mandatory revocation. Detailed revocation phase guards and target enforcement are governed by MDU-RAD-06.

| Execution status | Meaning |
| --- | --- |
| PENDING | Accepted or eligible for execution; no current valid worker claim required. |
| RUNNING | A worker holds a valid claim for unresolved mandatory revocation work. Independent best-effort cleanup retains phase COMPLETED, executionStatus SUCCEEDED, and aggregateStatus COMPLETED. |
| WAITING | Awaiting external evidence or reconciliation of unresolved mandatory absence/uncertain-creation checks. |
| RETRY_PENDING | Temporary mandatory failure; retry scheduled according to persisted nextRetryAt and retry policy. |
| FAILED | Permanent mandatory failure or exhausted automatic mandatory retries; mandatory revocation remains incomplete and authorized intervention is required. |
| SUCCEEDED | Mandatory revocation (durable fence and credential disablement or authoritative absence) confirmed and completion recorded durably; paired with phase COMPLETED. |

| From | Event / guard | To | Required effect |
| --- | --- | --- | --- |
| PENDING | Worker acquires valid exclusive claim | RUNNING | Resume the persisted phase and unresolved work. |
| RUNNING | Current phase confirmed, mandatory work remains | RUNNING | Atomically persist confirmation and advance phase; retain valid claim or hand off durably to PENDING. |
| RUNNING | Mandatory absence or uncertain-creation reconciliation cannot yet complete | WAITING | Persist outstanding reconciliation criteria and release claim without falsely completing. |
| RUNNING | Retryable mandatory error | RETRY_PENDING | Persist error, retryCount and nextRetryAt; release claim without resetting phase. |
| RUNNING | Permanent mandatory failure or automatic mandatory retry limit exhausted | FAILED | Persist failure and outstanding mandatory work; release claim without restoring the revoked credential. |
| WAITING | Relevant evidence changes or reconciliation is due | PENDING | Reconcile unresolved mandatory work and re-evaluate current evidence. |
| RETRY_PENDING | Retry due | PENDING | Resume unresolved mandatory phase. |
| RUNNING | Claim expires or worker is abandoned | PENDING | Recover with a new fenced claim; reconcile uncertain effects before repeating any external mutation. |
| FAILED | Authenticated, authorized manual retry after applicable validation | PENDING | Preserve original operation identity, scope, phase, fences, confirmations and error history; schedule only unresolved work. |
| RUNNING | Mandatory revocation confirmed (durable fence + credential disablement or authoritative absence) | SUCCEEDED | Atomically persist phase COMPLETED, aggregateStatus COMPLETED, executionStatus SUCCEEDED, and `evidenceValid=true`. Independent best-effort cleanup targets continue bounded retries separately if unresolved. |

Use durable exclusive worker ownership (e.g. workerId, leaseExpiresAt and monotonically increasing claimGeneration, or an equivalent mechanism). Claim acquisition, renewal, progress and completion must reject expired or superseded ownership; an expired claim cannot be revived by its former worker. Fence late results and validate occupancy/credential/session identity and current scope before dispatch and before recording effects. Worker fencing alone cannot retract already dispatched external requests. Use stable target correlation and pre-dispatch replacement authentication checks to skip unsafe or ambiguous disconnects. A residual risk remains that an already dispatched or asynchronously queued request may execute after replacement authentication. A manual retry or execution failure must never clear a revocation fence, re-enable a credential or allocate a new occupancy generation.

Expose the stable operation reference and aggregate status separately from durable credential/fence confirmation. MDU does not maintain a duplicate internal FSM.

| Aggregate revocation status | Meaning |
| --- | --- |
| PENDING | Accepted or in progress (including waiting/retry); mandatory revocation not yet confirmed. |
| FAILED | Intervention required; mandatory revocation (fence or credential disablement/absence) failed. |
| COMPLETED | Mandatory revocation (durable fence and credential disablement or authoritative absence) confirmed for the applicable scope. Does not imply confirmed Wi-Fi or Layer 2 isolation. |

Detailed phase, execution status, errors and per-target cleanup outcomes may be returned as authorized diagnostics. Aggregate `COMPLETED` corresponds to durable `COMPLETED`/`SUCCEEDED` with `evidenceValid=true`, not merely successful API acceptance, and does not assert Wi-Fi session termination. Exact storage layout and wire names remain subject to contract finalization.

### Wi-Fi revocation workflow and enforcement contract (Findings 25 and 26)

RADIUSDesk is the sole owner of the asynchronous Wi-Fi revocation workflow, including durable fencing, credential disablement, discovery and best-effort disconnect of affected sessions, bounded cleanup retries, and mandatory completion reporting. MDU issues one logical revocation request and tracks its operation reference, fence confirmation, and mandatory revocation completion status. MDU can initiate gateway cleanup concurrently through OWPROV; replacement activation requires mandatory revocation completion (durable fence and confirmed credential disablement or authoritative absence), gateway policy/authorization/isolation guards, and terminal-occupancy/stale-intent checks. Pending, failed, or skipped optional Wi-Fi cleanup does not block replacement activation. No mandatory Kafka integration, duplicate per-target workflow in MDU/OWPROV or mandatory OWPROV topology lookup is required.

#### Proposed revocation REST contract

| Operation | Required semantics |
| --- | --- |
| POST /api/v1/ppsk/revoke | Authenticate and authorize MDU; accept stable operationId/idempotency binding, occupancyId/accessGeneration and immutable revocation scope (terminal occupancy invalidation or explicitly scoped corrective credential/intent revocation). Persist intent before acknowledging acceptance; matching duplicate returns the original operation reference and current confirmation, conflicting reuse is rejected. Do not equate accepted intent with installed fence or completed mandatory revocation. |
| GET /api/v1/ppsk/operations/{operationId} | Authenticated read-only lookup of original scope/outcome, separate durable fence/credential disablement confirmation, mandatory completion status (`aggregateStatus=COMPLETED`, `executionStatus=SUCCEEDED`, `evidenceValid=true`), and per-target cleanup diagnostics. Unknown or missing evidence is not success. No plaintext credential or mutation. |
| Authorized manual retry (`POST /api/v1/ppsk/revocations/{operationId}/retry`) | Resume unresolved work with the same immutable scope, phase, confirmations, and fences (`202 Accepted`; bumps `max_retries` if exhausted). Per `MduRevocationService::retryRevocation()` (`MduRevocationService.php:328–419`), if mandatory revocation is already `COMPLETED` with `executionStatus=SUCCEEDED` and `evidenceValid=true`, returns HTTP `200 OK` with the existing successful status without reopening the completed mandatory operation; if `RUNNING` with an active lease, returns `409 REVOCATION_CURRENTLY_RUNNING`. Never clears revocation fences or re-enables credentials. |

Routes and wire schemas are proposed. Stable operation correlation must survive timeouts, duplicates and restarts; if the response is lost, MDU queries or retries the original operation rather than creating competing cleanup. A durable acceptance response may precede fence installation; MDU must treat this propagation interval as unresolved and must not infer denial or permit replacement activation from acceptance alone. Install the fence promptly, and never dispatch session termination before the applicable credential/fence mutation is durably confirmed.

#### Business phase transitions

| Current phase | Transition guard | Next phase | Durable effect |
| --- | --- | --- | --- |
| PENDING | Immutable authorized revocation intent persisted and execution claimed | REVOKING_CREDENTIAL | Resume credential/fence enforcement for the original scope. |
| REVOKING_CREDENTIAL | Applicable terminal occupancy or corrective intent fence and disablement/absence of matching credential confirmed atomically | REVOKING_SESSIONS | Persist credential-level confirmation and proceed to mandatory completion verification (without running external disconnects). Missing credential row alone does not skip fence installation or authoritative absence verification. |
| REVOKING_SESSIONS | Mandatory credential disablement or authoritative absence verification cannot yet be confirmed | REVOKING_SESSIONS | Persist unresolved mandatory work and wait/retry/failure status per Finding 24. Never restore a revoked key. |
| REVOKING_SESSIONS | Durable fence and credential disablement or authoritative absence confirmed | COMPLETED | Atomically record mandatory completion (`phase=COMPLETED`, `executionStatus=SUCCEEDED`, `aggregateStatus=COMPLETED`, `evidenceValid=true`) and durable `cleanup_status=PENDING` in the same transaction without waiting for external disconnects. Post-completion cleanup worker discovers targets and runs bounded best-effort disconnect retries independently without reopening mandatory completion. |

Business phase is independent of retry/execution status as specified in Finding 24. Recover the unresolved mandatory phase after failure or restart, and continue bounded cleanup retries independently for unresolved optional disconnect targets without reopening completed mandatory revocation. Do not reopen terminal occupancy authorization.

#### Session discovery and targeted enforcement

Discover disconnect targets solely from successful PPSK authentication events (`mdu_ppsk_auth_events`) associated with the revoked credential/occupancy and tenant scope. Accounting (`radacct`) is supplementary diagnostic information only, not a target discovery prerequisite or a mandatory completion prerequisite. Preserve original NAT handling, OWPROV, hostapd, and direct RADIUS routing when resolving delivery endpoints.

Issue a targeted RFC 5176 Disconnect-Request via the explicitly configured Dynamic Client delivery mode (`RADIUS_COA` for `direct` or `OWGW_PROXY` for `owgw_proxy` with TIP serial VSA `58888:1`), without requiring `Acct-Session-Id`. Missing or invalid `coa_delivery_mode` resolves to `UNMAPPED` without guessing. Before dispatch and when recording results, revalidate scope, target identity, current worker claim, and whether the client MAC has subsequently authenticated with an active replacement credential; never dispatch an ambiguous disconnect against an active replacement session.

| Outcome | Target status | Required behavior |
| --- | --- | --- |
| RADIUS ACK | `DISCONNECT_SENT` | Record actual AP ACK (`disconnect_ack=1`); ACK alone does not establish complete Wi-Fi or Layer 2 isolation. |
| Queue/API accepted without AP ACK | `DISCONNECT_SENT`, `disconnect_ack=0` | Record terminal delivery handoff for legacy non-MDU queue delivery without setting `disconnect_ack=1` or issuing normal duplicate retries. |
| RADIUS NAK | `FAILED` | Record NAK and Error-Cause if available; no automatic retry. |
| Timeout or recoverable delivery failure | `PENDING` | Persist error and schedule bounded retry with backoff; after retry exhaustion, transition to `FAILED`. |
| Offline AP | `WAITING_OFFLINE` | Schedule bounded retry with backoff; after retry exhaustion, transition to `FAILED`. |
| Unmapped endpoint or exhausted retries | `FAILED` | Record terminal cleanup outcome without blocking mandatory revocation or fresh authorized provisioning. |
| Unsafe replacement disconnect | `FAILED` (with skip reason) | Skip dispatch when the MAC has authenticated with an active replacement credential; never mark skipped targets as `CONFIRMED`. |
| Independently verified session closure | `CONFIRMED` | Record only when independent evidence establishes session termination (never inferred from ACK, API acceptance, or missing accounting alone). |

Mandatory revocation retries and optional cleanup retries are independent: mandatory retries apply only until durable fence and credential disablement (or authoritative absence) are confirmed; optional cleanup retries are bounded per target and never block or reopen `COMPLETED` mandatory revocation.

Validate actual AX835/OpenWiFi firmware and deployed accounting, endpoint reachability, disconnect behaviour, PPSK/PMK caching and roaming, offline/reconnect, NAT routing, and Layer 2 isolation in production hardware testing.

### Durable occupancy revocation fence (Finding 27)

Revocation is an occupancy authorization decision, not merely a credential-row update. Persist an independent durable fence even when no PPSK has ever existed or the credential has been deleted. MDU owns immutable, never-reused occupancyId and accessGeneration allocation; RADIUSDesk validates and stores the applicable generation and terminal authorization state. A replacement resident receives a new occupancyId even when apartment and VLAN are unchanged. The fence must not be keyed solely by apartment, VLAN, subscriber identity or credential row.

| Existing occupancy fence | Incoming request | Required outcome |
| --- | --- | --- |
| No fence / no credential | Valid authorized initial ensure-active | Atomically establish applicable authorization fence, credential/VLAN binding and successful operation evidence, subject to all initial provisioning guards. |
| No fence / no credential | Authenticated authoritative occupancy revocation | Atomically establish terminal REVOKED fence and durable revocation correlation; reconcile possible sessions or in-flight effects despite credential absence. |
| Nonterminal authorization | Current authorized mutation | Validate immutable intent and applicable MDU generation; serialize with competing mutations against the same occupancy. |
| Nonterminal authorization | Stale generation | Reject stale mutation; do not overwrite newer authorization or affect another occupancy. Reconcile any conflicting authoritative invalidation with MDU rather than treating it as successful cleanup. |
| Nonterminal authorization | Applicable authoritative terminal revocation | Atomically install terminal REVOKED fence and disable any matching credential; persist credential-level confirmation separately from session enforcement. |
| REVOKED | Matching duplicate revoke or historical operation replay | Return original outcome/reference and separate current enforcement status; no credential reactivation or unnecessary repeated enforcement. |
| REVOKED | New or delayed ensure-active/replacement, at any generation | Reject mutation permanently. A higher generation cannot reopen a terminally revoked occupancy. |
| Old occupancy revoked; new occupancy uses same VLAN | Late old-occupancy mutation, disconnect or result | Scope strictly to the original occupancy/credential/session identity. Reject stale credential mutations and skip unsafe disconnects detected before dispatch. Delayed execution of previously dispatched disconnect requests remains an accepted residual risk. |

Serialize the fence check and credential mutation in the same local database transaction across all RADIUSDesk replicas. This includes the absent-row case: use an atomic insert/unique occupancy identity and transactional serialization, or equivalent mechanism that prevents concurrent first creation and tombstone insertion from bypassing each other. Never rely on an unlocked preliminary existence or generation check. Atomically persist fence/credential effects and corresponding durable operation confirmation; do not report installed fence before commit.

| Concurrent operation scenario | Required result |
| --- | --- |
| Initial creation commits first | Applicable terminal revocation disables that credential and reconciles any affected sessions, including concurrent authentication. |
| Terminal revocation commits first | Initial creation or replacement for that occupancy is rejected; no usable PPSK is created. |
| Creation and revocation arrive simultaneously, including when no row exists | Serialize at the occupancy mutation boundary; only the two safe commit orders above are possible. |
| Crash before commit | No partial successful mutation/confirmation; recover original operation without assuming completion. |
| Crash after commit or lost response | Recover durable fence and original outcome by stable correlation; never resurrect authorization or create another credential. |

MDU invalidation and RADIUSDesk fence installation are separate local transactions. A delayed request may reach RADIUSDesk before downstream fencing is installed; do not claim instantaneous distributed revocation. MDU treats mandatory revocation as unresolved until durable fence and credential disablement (or authoritative absence) are confirmed. Reconcile any credential/session established during that propagation window, and prevent replacement activation until mandatory revocation completion and all gateway policy, authorization, isolation, and stale-intent guards pass (optional Wi-Fi cleanup outcomes do not block replacement). After fence installation, stale management mutations must fail; best-effort disconnect cleanup for in-flight sessions continues independently.

Retain terminal fence identity and evidence independently of credential deletion and operation-history cleanup, across restart, replica recovery and container recreation with persistent storage. Any retention/compaction policy must preserve rejection of delayed or replayed revoked-occupancy operations for their entire possible lifetime; absent records after cleanup must not be interpreted as fresh authorization. Corrective disablement of an invalid credential/intent while occupancy remains eligible is not terminal occupancy revocation and must retain its own scope/fence as specified in MDU-RAD-06/07. No additional asynchronous FSM is required for the fence itself.

## 4. Data ownership and persistence

RADIUSDesk owns the following logical durable records (physical schema TBD):

| Record | Required data |
| --- | --- |
| Occupancy authorization fence | Immutable never-reused occupancyId, latest applicable MDU-issued accessGeneration, authorization state, revokedAt and revocationOperationId or equivalent durable terminal evidence independent of credential existence; preserve rejection of revoked occupancy after credential or operation-history cleanup. |
| Credential | Safe credential reference, protected secret, occupancy/VLAN binding and active/inactive authentication state; original authorized creation operation reference. |
| Credential operation | Stable operationId/idempotency key, immutable request/authorization binding (occupancy fence, VLAN, original effective Billing resourceVersion/deadline, applied gateway policy correlation), authoritative mutation/commit time and authorization evidence, original outcome, safe credential reference, errors; success atomic with credential mutation. Current credential status read separately; no plaintext in operation evidence. |
| Wi-Fi revocation operation | Stable operation/reference and revocation fence or corrective credential/intent scope, independent phase and executionStatus, immutable idempotency binding, per-client session and serving AP identifiers, target endpoint/enforcement evidence, stable per-target correlation and exact credential/session identity, applicable cache/isolation and discovery coverage confirmation, retryCount/nextRetryAt/lastError, error history, workerId/leaseExpiresAt/claimGeneration or equivalent durable claim/fencing data, createdAt/updatedAt, aggregate status and diagnostics. Persist unresolved work across restart. |

MDU owns occupancyId/accessGeneration, activation reconciliation and safe credential/operation references; Billing owns authoritative commercial entitlement/resourceVersion. Retain only the authorization binding needed for historical proof, not a duplicate commercial lifecycle. OWPROV owns infrastructure and gateway policy; RADIUSDesk owns Wi-Fi revocation execution.

## 5. Dependencies and implementation boundaries

MDU drives authorization/lifecycle and creation reconciliation; RADIUSDesk owns credential mutations and asynchronous Wi-Fi revocation; OWPROV provides authoritative infrastructure and optional AP topology assistance; AP authenticates through RADIUS; OLG enforces internet access. Coordinate gateway-first creation, historical authorization/deadline enforcement, superseding invalidation propagation and corrective revocation contracts with MDU #40, OWPROV #144 and Billing. Verify OpenWiFi/AX835 session/accounting coverage, NAS endpoint mapping, transport/reachability, targeted Disconnect-Request or equivalent, actual session enforcement, PPSK/PMK/cache/roaming behavior and restart/reconnect against source/runtime. Historical AP discovery/cache invalidation is conditional on demonstrated need; incomplete evidence must not permit unauthorized private access. Exact delivery mechanism is TBD; RADIUSDesk remains sole workflow owner even if another service delivers the command. Capabilities are not asserted as existing.

## 6. Acceptance criteria

| ID | Scenario and expected result |
| --- | --- |
| AC-RAD-01 | Initial activation creates one active occupancy PPSK/VLAN mapping only after confirmed gateway application and valid MDU authorization/isolation; no mandatory inactive preparation or separate enablement; verified alternative-path isolation and required previous-occupancy cleanup precede the call (P08). |
| AC-RAD-02 | Concurrent/duplicate requests, lost response and restart recover the same original operation/credential, with atomic credential and outcome persistence and no duplicate usable key; conflicting operationId reuse is rejected; distinct concurrent initial requests cannot rotate or duplicate the credential; crashes before and after commit demonstrate atomic outcome recovery (P10, P14). |
| AC-RAD-03 | Failed/unconfirmed gateway application or failed authorization/isolation revalidation causes no ensure-active call or new PPSK; RADIUS failure or uncertain result leaves MDU activation incomplete pending reconciliation (P09). |
| AC-RAD-04 | Renewal, plan change, suspension, expiry and reactivation retain the same authorized PPSK/private LAN; gateway controls internet and ordinary commercial changes cause no credential mutation (P12). |
| AC-RAD-05 | Move-out revokes old credential; delayed old-occupancy operation cannot alter replacement (P13). Existing client sessions are disconnected or isolated, and devices cannot reconnect using revoked credentials. |
| AC-RAD-06 | Unauthorized management request denied; plaintext credentials absent from logs/events. |
| AC-RAD-07 | Default/shared PPSK fallback cannot grant revoked, disabled or otherwise unauthorized clients access to a private apartment VLAN. |
| AC-RAD-08 | Revocation before creation persists terminal fence even with no credential; absence alone cannot complete cleanup. Delayed create/ensure-active or replacement is rejected at mutation after fencing, including after restart or with higher generation for revoked occupancy. Reconcile uncertain effects and confirm authoritative absence/enforcement; old operations cannot modify replacement credentials. Test concurrent create/revoke in both commit orders, including absent-row serialization, and crash before/after fence commit. |
| AC-RAD-09 | Successful gateway application followed by credential mutation failure is independently observable; unknown outcome is not reported as confirmed active, and retries reconcile the original operation; a new operation is prohibited while the original can still commit. |
| AC-RAD-10 | RADIUSDesk revokes PPSK, identifies disconnect targets solely from successful PPSK authentication events (`mdu_ppsk_auth_events`), and sends targeted Disconnect-Requests via `RADIUS_COA` (`direct`) or `OWGW_PROXY` (`owgw_proxy` with TIP serial VSA `58888:1`) without requiring `Acct-Session-Id` or `radacct` records. Returning clients cannot re-authenticate via RADIUS using revoked PPSK. Disconnect-ACK does not falsely mark session termination `CONFIRMED`; historical `Acct-Stop` cannot confirm or suppress a disconnect; verify unrelated and replacement sessions remain protected. |
| AC-RAD-11 | Offline affected APs (`WAITING_OFFLINE`), timeouts (`PENDING`), NAKs (`FAILED`), unmapped endpoints (`FAILED`), and exhausted retries (`FAILED`) do not block mandatory revocation completion or fresh authorized provisioning once durable fencing and credential disablement/absence are confirmed. Independent bounded cleanup retries continue without reopening completed mandatory revocation; expired worker claims and late results are rejected, and manual retry preserves original scope and fences (returning existing success if mandatory revocation is already `COMPLETED` with `evidenceValid=true`). |
| AC-RAD-12 | Read-only authenticated operation lookup and completed POST replay return original outcome/evidence and separate current status without mutation, including after expiry/revocation. No plaintext secret in status; ambiguous/missing evidence is not success or definitive absence. |
| AC-RAD-13 | Delayed initial create at/after original accessValidUntil or with invalid time, revoked fence or known superseding authorization is rejected at mutation; no deadline extension. Reliable deadline/fence checks and atomic operation evidence survive restart. |
| AC-RAD-14 | Authorized pre-expiry credential creation followed by lost response/restart and expiry before MDU completion returns durable original success evidence and retains same otherwise authorized LAN/PPSK; no duplicate key or new mutation during recovery. |
| AC-RAD-15 | Uncertain, inconsistent or unauthorized creation does not allow another key or unauthorized disclosure; corrective revocation/disablement and affected session enforcement are confirmed before a new authorized operation. Correction of an invalid intent alone does not terminally revoke otherwise eligible occupancy; actual occupancy revocation is terminal. |
| AC-RAD-16 | RADIUSDesk is sole asynchronous Wi-Fi revocation owner, with authenticated REST initiation/status, durable fence/disablement/absence completion, and independent bounded best-effort disconnect retries. `aggregateStatus=COMPLETED`, `executionStatus=SUCCEEDED`, and `evidenceValid=true` represent mandatory revocation completion; pending, failed, or skipped optional cleanup does not block fresh authorized provisioning, while mandatory gateway policy, authorization, isolation, terminal occupancy, and stale-intent guards remain enforced. |
| AC-RAD-17 | Inject temporary failure, offline AP, unmapped endpoint, NAK, timeout, worker crash/claim expiry, and exhausted cleanup retries during revocation. Mandatory revocation completes when durable fence and credential disablement/absence are confirmed; mandatory DB/fence/disablement failures block completion and fresh provisioning; expired claims and late results are rejected; authorized manual retry preserves original scope/fences and returns existing success when mandatory revocation is already `COMPLETED` with `evidenceValid=true`. |
| AC-RAD-18 | On actual AX835/OpenWiFi hardware, validate MAC-based Disconnect-Request targeting across NAT/OWPROV/direct RADIUS routing, PPSK/PMK caching, roaming, and Layer 2 isolation while an unrelated occupancy remains active. Confirm rejected fresh RADIUS authentication, protection of replacement/unrelated sessions, and document any firmware-level caching or delayed asynchronous disconnect behavior. |
| AC-RAD-19 | Delay provisioning across MDU invalidation and RADIUSDesk fence installation; reconcile any credential established before the fence, reject all subsequent old-occupancy mutations including higher-generation creation, and preserve terminal rejection after credential deletion and restart. Reuse the apartment/VLAN only with a new occupancyId after mandatory revocation completion and required gateway/authorization/isolation checks; reject stale credential mutations and skip unsafe disconnects detected before dispatch (delayed execution of previously dispatched disconnect requests remains an accepted residual risk). |

### Accepted residual risks & production hardware validation requirements

The following residual risks are explicitly accepted by the current design:

- **Fresh RADIUS authorization vs. existing sessions:** Credential disablement prevents fresh successful RADIUS authentication, but does not by itself terminate already-associated Wi-Fi stations.
- **Cached PPSK/PMK and roaming:** Existing Wi-Fi sessions and AP-cached PPSK/PMK authorization may persist across roaming or delayed disconnect delivery.
- **Delayed asynchronous disconnects:** WebSocket-proxied (`OWGW_PROXY` -> AP `radius-gw-proxy`) and legacy queue-based disconnect commands can execute asynchronously after RADIUSdesk's pre-dispatch replacement check, creating a narrow window if a client re-authenticates concurrently.
- **External request retraction:** Worker claim fencing cannot retract an already-dispatched external CoA/HTTP/hostapd request.
- **Mandatory completion scope:** `aggregateStatus=COMPLETED`, `executionStatus=SUCCEEDED`, and `evidenceValid=true` confirm mandatory revocation (durable fence and credential disablement or authoritative absence), **not** Wi-Fi session termination or Layer 2 isolation.

**Production validation still required on AX835/OpenWiFi hardware:**
- End-to-end MAC-based `Disconnect-Request` targeting and execution on AX835 firmware.
- PPSK/PMK caching and fast-roaming behavior after credential disablement.
- Property NAT routing and `OWGW_PROXY` (`TIP-Serial` `58888:1`) targeting across shared-IP APs, including OWGW `coaConfig.servers[0]` response return-path correlation and `radius-gw-proxy` Request Authenticator compatibility.
- Layer 2 client isolation across private VLANs and default/fallback SSIDs.

## 7. Contract finalization / open items

Validate existing PPSK authentication filtering (`permanent_users.active = 1`) and management capabilities; extend only where absent. Finalize atomic create/ensure-active and read-only operation status routes/schema, immutable idempotency/authorization binding, reliable mutation-time deadline enforcement, superseding authorization propagation/fencing, historical outcome evidence and retention, corrective credential/session enforcement, asynchronous revocation initiation/status/diagnostics, secure generation/retrieval/disclosure and prevention of private-VLAN access through default fallback. Verify OpenWiFi/AX835 accounting/session coverage, NAS endpoint mapping/transport, disconnect and actual enforcement confirmation, cache/roaming bypass and reconnect/restart behavior; add optional OWPROV topology assistance or additional enforcement only where needed. Align MDU #40, OWPROV #144 and Billing contracts before implementation/release.

---

## 8. RADIUS Infrastructure Provisioning Architecture & API Specification

> **Status:** Finalized extension to PR #9 (`feat/mdu-ppsk-lifecycle`)

### 8.1 Finalized Transport & Client Identification Model

| Resource | Finalized Decision |
|---|---|
| Top-level OWPROV Entity / Property | Corresponding RADIUSdesk `Cloud` (`clouds.external_entity_id`) |
| Venue and nested Venue | No automatic Realm creation |
| Realm creation | Managed by MDU (`explicit` or `automatic` per logical SSID configuration) |
| SSID Realm selection | Select an existing Realm, or create a unique Realm via MDU (`external_reference`) |
| NAS-Identifier | Globally unique per AP–SSID combination (`dynamic_clients.nasidentifier_unique`) |
| NAS-Identifier & Dynamic Client owner | OWPROV |
| Shared secret | One unique secret per Property, generated by OWPROV (`nas.secret`) |
| RADIUS client identification | Source public IP (`Packet-Src-IP-Address` matched against `nas.nasname`) |
| Dynamic Client lookup | Global `NAS-Identifier` lookup (`dynamic_clients.nasidentifier`) |
| Authentication / Accounting ports | Standard UDP `1812` / `1813` (no dedicated Property ports, no RadSec, no local proxy) |

### 8.2 Service-to-Service Authorization Scopes & Transport Security (`MduServiceAuth`)

| Scope | Resource / Permission |
|---|---|
| `mdu:ppsk:read`, `mdu:ppsk:write`, `mdu:ppsk:revoke`, `mdu:ppsk:secret:read` | Existing PR #9 PPSK credential lifecycle (`mdu:ppsk:*` does **not** grant infrastructure scopes) |
| `mdu:cloud:read`, `mdu:cloud:write` | Cloud ensure/view/lookup/update/delete (`POST /ensure` requires unpinned client; `realm_id`-pinned clients blocked) |
| `mdu:realm:read`, `mdu:realm:write` | Realm ensure/list/view/update/delete, plus `realm_ssids` and `realm_vlans` prerequisites |
| `mdu:nas:read`, `mdu:nas:write` | Property NAS registration, IP update, secret rotation, disablement, deletion, and runtime sync retry (`POST /nas/sync/retry`); secrets never returned |
| `mdu:dynamic-client:read`, `mdu:dynamic-client:write` | Dynamic Client registration, lookup by `nasIdentifier`, update, delete |

#### HTTPS & Reverse-Proxy Environment Configuration (`cake4/rd_cake/config/Mdu.php`)

| Environment Variable | Default | Purpose |
|---|---|---|
| `RADIUSDESK_MDU_REQUIRE_HTTPS` | `true` | Require HTTPS across all `/api/v1/ppsk/*` and `/api/v1/mdu/*` endpoints (`false` only for isolated local/CI HTTP testing). |
| `RADIUSDESK_MDU_TRUST_PROXY_PROTO` | `false` | Disabled by default so caller-supplied `X-Forwarded-Proto: https` headers are ignored over insecure HTTP. |
| `RADIUSDESK_MDU_TRUSTED_PROXIES` | `""` | Comma-separated trusted proxy IPs/CIDRs (checked strictly against `REMOTE_ADDR`, never forwarding headers) required when `RADIUSDESK_MDU_TRUST_PROXY_PROTO=true`. |

| HTTPS required | Proxy trust | Connection | Expected result |
|---|---|---|---|
| `true` | `false` | Direct HTTPS | Accepted |
| `true` | `false` | Direct HTTP | Rejected (`426 INSECURE_TRANSPORT`) |
| `true` | `false` | HTTP with forwarded HTTPS header | Rejected (`426 INSECURE_TRANSPORT`) |
| `true` | `true` | HTTP from trusted proxy (`REMOTE_ADDR` in `RADIUSDESK_MDU_TRUSTED_PROXIES`) with `X-Forwarded-Proto: https` | Accepted |
| `true` | `true` | HTTP from untrusted source with `X-Forwarded-Proto: https` (or empty trusted proxy list) | Rejected (`426 INSECURE_TRANSPORT`) |
| `false` | `false` | Direct HTTP | Accepted |

### 8.3 Infrastructure Provisioning APIs (`/api/v1/mdu`)

1. **Cloud Provisioning (`/api/v1/mdu/clouds`)**
   - `POST /api/v1/mdu/clouds/ensure` (`mdu:cloud:write`): Idempotently ensures a Cloud keyed by immutable `externalEntityId` (`clouds.external_entity_id`).
   - `GET /api/v1/mdu/clouds/{cloudId}` & `GET /api/v1/mdu/clouds/by-external/{externalEntityId}` (`mdu:cloud:read`)
   - `PATCH /api/v1/mdu/clouds/{cloudId}` (`mdu:cloud:write`)
   - `DELETE /api/v1/mdu/clouds/{cloudId}` (`mdu:cloud:write`): Performs transactional, MDU-lifecycle-guarded cascading deletion of all Cloud-owned Realms, NAS entries, Dynamic Clients, Permanent Users (with RADIUS check/reply and PMK cleanup), Vouchers, Devices, and owned Cloud configuration tables, while preserving cross-Cloud Dynamic Clients (disabling them fail-closed if their final Realm binding was deleted) and historical MDU evidence tables (`mdu_credentials`, `mdu_occupancy_fences`, `mdu_ppsk_operations`, `mdu_revocation_operations`, `mdu_revocation_targets`, `mdu_nas_runtime_syncs`, `mdu_service_clients`). Blocks with `409 Conflict` (`MDU_ACTIVE_CREDENTIALS_EXIST`, `MDU_REVOCATION_UNRESOLVED`, or `MDU_PROVISIONING_IN_FLIGHT`) when unsafe MDU state exists, and executes FreeRADIUS `radmin` NAS cache eviction after commit (`503 DEGRADED_SYNC_PENDING` with retryable `mdu_nas_runtime_syncs` tasks on sync failure).
2. **Realm & Prerequisite Provisioning (`/api/v1/mdu/realms`)**
   - `POST /api/v1/mdu/realms/ensure` (`mdu:realm:write`): Supports explicit Realm creation and automatic SSID-config Realm creation keyed by `(cloud_id, external_reference)`. Optionally provisions `realm_ssids`, `realm_vlans`, and ensures a default `profiles` row under `cloud_id` so `MduPpskService` can provision immediately.
   - `GET /api/v1/mdu/clouds/{cloudId}/realms`, `GET /api/v1/mdu/realms/{realmId}`, `PATCH /api/v1/mdu/realms/{realmId}`
   - `DELETE /api/v1/mdu/realms/{realmId}` (`mdu:realm:write`): Performs transactional, MDU-lifecycle-guarded cascading deletion of Realm-owned non-MDU dependencies (`permanent_users` + `radcheck`/`radreply`/`realm_pmks`, `vouchers`, `devices`, `realm_vlans`, `realm_ssids`, `realm_admins`, `na_realms`, `dynamic_client_realms`). Blocks with `409 Conflict` (`MDU_ACTIVE_CREDENTIALS_EXIST`, `MDU_REVOCATION_UNRESOLVED`, or `MDU_PROVISIONING_IN_FLIGHT`) when active/unreconciled MDU state exists; fails closed (`dynamic_clients.active = 0`) on any Dynamic Client losing its final Realm binding while preserving Dynamic Client records and cross-Cloud NAS entities.
   - `POST /api/v1/mdu/realms/{realmId}/ssids` and `POST /api/v1/mdu/realms/{realmId}/vlans` (`mdu:realm:write`).
3. **Property NAS Registration (`/api/v1/mdu/nas`)**
   - `POST /api/v1/mdu/nas/register` (`mdu:nas:write`): Registers `(cloudId, name, publicIp, sharedSecret)` into `nas` (`nasname = publicIp`, `shortname = name`, `secret = sharedSecret`, `active = 1`). Rejects `publicIp` owned by a different Cloud (`409 PUBLIC_IP_CONFLICT`). Never exposes `secret` in responses or logs.
   - `GET /api/v1/mdu/clouds/{cloudId}/nas`, `GET /api/v1/mdu/nas/{nasId}`, `PATCH /api/v1/mdu/nas/{nasId}`, `DELETE /api/v1/mdu/nas/{nasId}`, and `POST /api/v1/mdu/nas/sync/retry` (optional `{cloudId, nasId, ipAddress}` filters).
   - IP updates, secret rotations, disablement (`active=false`), and deletion lock the target `nas` record (`SELECT ... FOR UPDATE`) inside a short transaction (with advisory IP lock serialization for initial registration and IP reassignment), compute sync requirements from locked state, bump `sync_generation`, and release all DB/advisory locks before calling `RadminClientSync::evictClient()` (`radmin_wrapper.pl del_client <ip>` -> `radmin -e "del client ipaddr <ip>"`). `executeSyncTasks()` checks `mdu_nas_runtime_syncs` (`sync_generation` and `status`) before eviction to skip superseded or already-`SYNCED` tasks and fences updates conditionally on `sync_generation`.
4. **Dynamic Client Provisioning (`/api/v1/mdu/dynamic-clients`)**
   - `POST /api/v1/mdu/dynamic-clients/register` (`mdu:dynamic-client:write`): Uses unified validation and normalization across creation, idempotent retry comparison, duplicate-insert conflict recovery, and `PATCH`/`PUT` updates:
     - `defaultVlan`: integer/digit string `0..4094`, omitted/`null` -> `100`, `""`/invalid -> `422 INVALID_DEFAULT_VLAN`.
     - `ppskDefaultVlan`: integer/digit string `0..4094` stored as `'0'..'4094'`, omitted/`null` -> unconfigured (no setting row; `null` deletes row on `PATCH`/`PUT`), `""`/invalid -> `422 INVALID_PPSK_DEFAULT_VLAN`.
     - `ppskRecordMac`: `true`/`1`/`'1'`/`'true'` -> `'1'`, `false`/`0`/`'0'`/`'false'` -> `'0'`, omitted/`null` -> unconfigured (`null` deletes row on `PATCH`/`PUT`), `""`/invalid -> `422 INVALID_PPSK_RECORD_MAC`.
     - `ppskDefaultKey` & `defaultKey`: omitted/`null`/`''` -> unconfigured (`''` for `default_key`; no `ppsk_default_key` row, and deleted on `PATCH`/`PUT` when `null`/`''`).
     - `availableForAll` & `active`: strict booleans (`availableForAll=true` with non-empty `realmIds` rejected with `422 REALM_IDS_CONFLICT`; invalid booleans/empty string rejected `422`); `realmIds` normalized to sorted positive unique integer IDs.
     - `coaDeliveryMode` (`direct` | `owgw_proxy`) and `apSerial` (required for `owgw_proxy`), stored in `dynamic_client_settings`; partial updates validate against the merged locked configuration. Destination IP, port (`coa_port`), and shared secret (`secret`) are reused from the Cloud's single active `nas` registration (supplied by OWPROV during AP/SSID infrastructure provisioning, not during subscriber activation; no `nasId` field is introduced).
     - Returns `201 Created` when newly created, `200 OK` without mutations when matching all normalized configuration, `409 DYNAMIC_CLIENT_CONFLICT` when conflicting in the same Cloud, and `409 NAS_IDENTIFIER_CONFLICT` across Clouds.
   - `GET /api/v1/mdu/dynamic-clients/by-nas-identifier/{nasIdentifier}`, `PATCH /api/v1/mdu/dynamic-clients/{dynamicClientId}`, `PUT /api/v1/mdu/dynamic-clients/{dynamicClientId}`, `DELETE /api/v1/mdu/dynamic-clients/{dynamicClientId}` (use `PATCH`/`PUT` for intentional configuration changes).

### 8.4 FreeRADIUS Runtime NAS Synchronization & Authentication Flow

- `sites-available/dynamic-clients` queries `SELECT secret FROM nas WHERE nasname = '%{Packet-Src-IP-Address}' AND active = 1 LIMIT 1` (`lifetime = 300`, `FreeRADIUS-Client-Require-MA = yes`, `FreeRADIUS-Client-Virtual-Server = "radiusdesk-plain"`). Common-secret (`testing123`) fallback is disabled so unregistered/deleted/disabled Properties cannot bypass Property-specific secrets.
- `sites-enabled/control-socket` is enabled (`mode = rw`) so `radmin_wrapper.pl del_client <ip>` evicts stale/rotated/disabled client entries immediately without restarting FreeRADIUS.
- `policy.d/radiusdesk` executes `RADIUSdesk_find_dynamic_client` **before** `pl_ppsk`, and `ppsk.pl` filters `dynamic_clients.active = 1`, preventing disabled or unknown Dynamic Clients from reaching PPSK evaluation.

```mermaid
sequenceDiagram
    participant AP as Property AP (behind NAT)
    participant FR as FreeRADIUS (1812/1813)
    participant SQL as MariaDB (nas / dynamic_clients / ppsk)
    AP->>FR: Access-Request (SrcIP, NAS-Identifier, Message-Auth)
    FR->>SQL: dynamic_clients: SELECT secret FROM nas WHERE nasname=SrcIP AND active=1
    SQL-->>FR: Property shared secret (or drop if absent)
    FR->>FR: Verify Message-Authenticator / Request Authenticator
    FR->>SQL: RADIUSdesk_find_dynamic_client (NAS-Identifier, active=1)
    SQL-->>FR: Active Dynamic Client & Realm
    FR->>SQL: pl_ppsk / policy checks (SSID, Realm, PMK, occupancy fence)
    FR-->>AP: Access-Accept (Tunnel-Password, Tunnel-Private-Group-Id) or Access-Reject
```

### 8.5 Concurrency Guarantees, Compatibility & Known Limitations

- **Parent deletion & dependent-resource locking hierarchy**: MDU provisioning and cascade deletion services acquire parent locks in deterministic ascending order inside database transactions — Level 1 `clouds` (`SELECT ... FOR UPDATE`), Level 2 `realms` (`SELECT ... FOR UPDATE ORDER BY id ASC`, preserving cross-Cloud Realm associations), Level 3 `dynamic_clients` / `nas` (`ORDER BY id ASC FOR UPDATE`), and MDU lifecycle/evidence checks (`LOCK IN SHARE MODE` on `mdu_credentials`, `mdu_occupancy_fences`, `mdu_revocation_operations`, `mdu_ppsk_operations`). Safe cascading deletion is shared across `/api/v1/mdu/clouds/{cloudId}`, `/api/v1/mdu/realms/{realmId}`, and legacy UI `CloudsController::delete()` / `RealmsController::delete()`; `PermanentUsersTable::beforeDelete()` continues blocking direct deletion of MDU-linked users unless revoked/completed cascade verification explicitly permits cleanup.
- **Revocation across NAT-shared APs**: `RadiusDisconnectExecutor` resolves via `nasIdentifier -> Dynamic Client -> cloud_id -> NAS` (requiring **exactly one** active `nas` record for the Property Cloud), reads explicit per-AP `coa_delivery_mode` (`direct` or `owgw_proxy`) and `ap_serial` from `dynamic_client_settings`, and reuses `nas.nasname`, `nas.coa_port`, and `nas.secret` (no `nasId` field, no `nas.nasidentifier` match requirement, and no fallback to `last_contact_ip`, legacy `coa_ip`/`coa_secret`/`ppsk_coa_secret`, or global `DynamicClients.shared_secret`). For `owgw_proxy`, it sends a RADIUS `Disconnect-Request` with `TIP-Serial` (`58888:1`) to `nas.nasname:nas.coa_port` and omits `NAS-IP-Address` so AP `radius-gw-proxy` does not mutate `TLV_NAS_IP` in-place and invalidate the Request Authenticator. Missing, disabled, or multiple active NAS records in the Cloud resolve to `UNMAPPED` without guessing. Note: `MduNasService` enforces globally unique `nas.nasname` across Clouds (`409 PUBLIC_IP_CONFLICT`).
- **Public IP changes & secret rotation**: Updating `publicIp` or `sharedSecret` via `PATCH /api/v1/mdu/nas/{nasId}` updates `nas` and evicts both old and new IPs via `radmin` outside database transactions/locks.
- **Known shared-infrastructure & legacy notes**:
  - `dynamic_clients` authenticates packets by `Packet-Src-IP-Address` (`nas.nasname`) while `RADIUSdesk_find_dynamic_client` performs a global `nasidentifier` lookup without mandatory Cloud matching between `nas.cloud_id` and `dynamic_clients.cloud_id` (shared network infrastructure by design).
  - Existing RADIUSdesk schema (`rd.sql`) omits SQL `FOREIGN KEY` constraints on `realms.cloud_id`, `nas.cloud_id`, `dynamic_clients.cloud_id`, `permanent_users`, and `dynamic_client_realms`; `CloudsController::delete()` and `RealmsController::delete()` now delegate to `MduCloudService` / `MduRealmService` (including MDU lifecycle safety checks and post-commit FreeRADIUS NAS cache eviction), while other legacy Web-UI CakePHP write actions (`DynamicClientsController`, `NasController`, `PermanentUsersController`) still use standard CakePHP Table operations.

