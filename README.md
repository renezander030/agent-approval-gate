# agent-approval-gate

**AI agents should draft. Code should validate. Humans should approve. Systems should dispatch.**

A portable contract pattern for adding approval gates to AI automation workflows.
Use it when an agent wants to send a message, update a record, create a ticket, call
an API, or trigger another workflow.

This repo is opinion + versioned JSON Schemas + conformance examples. It is not a
framework. Drop the contracts into your own stack and keep the side-effect credential
away from the agent.

## The pattern

```text
AI Agent -> ProposedAction -> ValidationRecord -> ReviewSnapshot
                                                    |
                                                    v
                                ApprovalRequest -> ApprovalRecord
                                                    |
                                         ResolutionRecord
                                                    |
                                  dispatch-time authority check
                                                    |
                                                    v
                                      deterministic Dispatcher
                                                    |
                                                    v
                         DispatchRecord + complete audit snapshot
```

Nine boundaries make the gate real:

1. **ProposedAction** serializes the complete action. Its RFC 8785 digest binds the
   action type, call identity, arguments, tenant, expiry, risk, and idempotency key.
2. **Delegation provenance** preserves stable agent and nested call identities from
   the root invocation through the terminal action.
3. **ValidationRecord** attests that the exact action passed structural, payload,
   semantic, policy-input, and authority-input checks before notification.
4. **ReviewSnapshot** binds the complete arguments and other decision material shown
   to the approver to the action and payload hashes.
5. **ApprovalRequest** is durable, addressable state. A callback resolves one known,
   pending request and the approved request is consumed exactly once.
6. **ApprovalRecord** names the actor, enforces separation of duties, and binds the
   decision to the immutable policy revision and reviewed content.
7. **ResolutionRecord** durably returns the terminal decision without reopening an
   approval when delivery or agent resumption fails.
8. **Dispatcher** revalidates current authority immediately before invocation, uses
   the stable idempotency key, and preserves explicitly unknown outcomes.
9. **Audit stream** is append-only, redacted, and hash-linked; its export manifest
   proves the expected count, sequence bounds, event-set digest, and terminal hash.

If the agent still has the side-effect credential, the approval path remains optional
from the agent's point of view.

## Contracts in v3.5.0

| Contract | Purpose |
|---|---|
| [`proposed-action.schema.json`](schemas/proposed-action.schema.json) | Exact action draft, expiry, risk, payload schema, and idempotency identity |
| [`validation-record.schema.json`](schemas/validation-record.schema.json) | Immutable pre-notification validation result for an exact action |
| [`review-snapshot.schema.json`](schemas/review-snapshot.schema.json) | Exact decision material shown to the approver, bound by canonical hashes |
| [`approval-policy.schema.json`](schemas/approval-policy.schema.json) | Immutable policy revision, material inputs, quorum, and channel requirements |
| [`approval-request.schema.json`](schemas/approval-request.schema.json) | Durable pending identity, notifications, terminal state, and single-use consumption |
| [`approval-pending-notice.schema.json`](schemas/approval-pending-notice.schema.json) | What the agent and its parent calls receive while a request waits on a human |
| [`approval-record.schema.json`](schemas/approval-record.schema.json) | Human or policy decision, action and payload hashes, signatures, and settlement evidence |
| [`resolution-record.schema.json`](schemas/resolution-record.schema.json) | Durable terminal receipt with independent delivery and acknowledgement state |
| [`authority-snapshot.schema.json`](schemas/authority-snapshot.schema.json) | Dispatch-time authority status for approver, policy, workspace, and dispatcher |
| [`dispatch-record.schema.json`](schemas/dispatch-record.schema.json) | Attempt ceiling, provider outcome, unknown-outcome handling, and reconciliation |
| [`audit-event.schema.json`](schemas/audit-event.schema.json) | Redacted lifecycle evidence with actor, event time, ingestion time, and hash chain |
| [`audit-snapshot.schema.json`](schemas/audit-snapshot.schema.json) | Completeness manifest for one exported audit-event set |
| [`approval-envelope.schema.json`](schemas/approval-envelope.schema.json) | Portable bundle plus cross-contract profile for a completed lifecycle |
| [`actions/*.schema.json`](schemas/actions/) | Strict payload references for `email.send`, `crm.update_record`, `ticket.create`, `db.update_row`, `api.call`, `n8n.trigger_workflow`, `shell.exec`, `file.write`, and `network.egress`, each naming the fields the approver must see as the target |

Schema IDs are pinned to the `v3.5.0` release. Pin a released ID in production; do not
resolve schemas from the mutable default branch.

## Coming from OpenAI dots

OpenAI's [dots](https://openai.com/index/introducing-dots/) (always-on agents in
ChatGPT, September 2026) give each kind of action one of four behaviors through
Custom Rules, on top of built-in requirements that cannot be overridden
([Help Center](https://help.openai.com/en/articles/20001529-dots-privacy-security-and-safety-faqs)).
The same decisions in contract terms:

| dots behavior | In the contracts |
|---|---|
| Take action without asking | `ApprovalPolicySnapshot.outcome: auto_approve` under `allow_auto_approval: true`; the `ApprovalRecord` is `auto_approved` by a policy actor |
| Take action if pre-approved | `auto_approve` that cites a human's [standing grant](examples/standing-grant-envelope.json) with its scope, `expires_at` and `max_uses`; `requirements.require_standing_grant` makes the grant mandatory. A human's rejection of the exact action outranks the grant until a later human approval lifts it with `lifted_rejection` |
| Ask before taking action | `require_approval`: a durable `ApprovalRequest`, the `ReviewSnapshot` the person saw, and a human `ApprovalRecord` |
| Hand off to you | `deny` for the agent, with `agent_feedback` saying the person completes it; nothing reaches the dispatcher. The contracts have no separate hand-off state |
| Built-in requirements (a delete or install asks each time) | `requirements.human_required_effects` on the action's `effects` hints (server, agent, and unsourced hints use conservative values; only independently verified `effects_source: "gate"` hints may relax them): no policy outcome or standing grant can auto-approve a `destructive` or `open_world` action. A `deny` rule wins over every other rule |
| An approval covers one action | The request is consumed exactly once, and its digest binds the arguments, target and idempotency key |
| Auto-review sits outside the agent's reach | The dispatcher holds the side-effect credential and rechecks authority at dispatch; an `external_pdp` evaluator keeps the policy decision out of the agent's runtime |

What the contracts add to the user-facing model dots publishes: the reviewed
content is bound by hash, the decision names the policy revision it used, an
unknown provider outcome is kept as unknown rather than retried, and the audit
stream exports with a completeness manifest. dots itself is a hosted product;
the contracts are for teams that run their own agents and need the same
decisions as evidence.

## Quick start

1. Validate the proposal and payload, record every required check in a passed
   `ValidationRecord`, and refuse admission on any failed or missing check.
2. Canonicalize the complete `ProposedAction` with RFC 8785 and store its SHA-256 as
   `action_hash` on the approval request.
3. Persist a `ReviewSnapshot` and request before notifying any channel. Resolve
   callbacks only by the pending request revision, tenant, nonce, action hash, and
   exact reviewed-content hash.
4. Recompute the effective action after any JSON Patch modifications. Enforce the
   policy's approver eligibility, exclusion, requester/agent separation, and signing
   key rules before writing an append-only `ApprovalRecord`.
5. Emit a durable `ResolutionRecord`; retry only its delivery when agent resumption
   fails. Never repeat the decision or create a fresh execution grant.
6. Atomically consume the approved request, revalidate current authority, then
   dispatch with the stable `idempotency_key`. An unknown provider outcome goes to
   reconciliation, not retry.
7. Append the lifecycle events and export them with an `AuditSnapshot`. Never put raw
   payloads, credentials, callback tokens, or provider secrets in failure or audit
   details.

The complete synthetic lifecycle is in
[`examples/approval-envelope.json`](examples/approval-envelope.json). The validator
checks IDs, hashes, quorum, expiry, sequence linkage, and attempt ceilings that JSON
Schema alone cannot compare across documents.

Version 3 also supplies complete [edited](examples/edited-envelope.json),
[rejected](examples/rejected-envelope.json), [expired](examples/expired-envelope.json),
and [recovered](examples/recovered-envelope.json) lifecycles. Refusal is a normal
terminal result; it requires neither an approving decision nor a provider invocation.
Recovery retains the unknown attempt, a linked reconciliation record, and a bounded
retry with fresh authority. The portable vectors in
[`tests/hardening.json`](tests/hardening.json) cover these boundaries.

Version 3.1 adds a fail-closed policy outcome (`require_approval`, `auto_approve`, or
`deny`; anything else is recorded as `deny`), [revocation](examples/revoked-envelope.json)
of an approved request until the moment it is consumed, structured `agent_feedback` on
refusals so the agent can revise instead of re-asking, an `mcp_elicitation` channel
([profile](docs/mcp-elicitation.md)), and review-target binding for every action type.

Version 3.2 adds policy rules with a fixed deny > require_approval > auto_approve
precedence, an opt-in human escalation when the evaluator cannot answer, effect hints
that can require a human, [standing grants](examples/standing-grant-envelope.json)
with an expiry and a use ceiling, [target preconditions](examples/precondition-envelope.json)
checked before dispatch, [execution grants](examples/granted-envelope.json) a provider
can verify, `shell.exec` and `file.write` action schemas, and `teams` and `cli`
channels. [`docs/framework-mapping.md`](docs/framework-mapping.md) maps LangGraph,
the OpenAI Agents SDK, the Vercel AI SDK, Google ADK, pydantic-ai, Mastra, MCP, and
coding-agent hooks onto the records.

Version 3.3 makes waiting, delegated, and refused approvals legible. A
[delegated](examples/delegated-envelope.json) call's request records how its review
climbed the delegation chain, and a relaying agent never decides. A pending notice tells
the agent and its parent calls that a human is deciding, until when, and how to resume.
Pending requests can be [escalated](examples/escalated-envelope.json) to named actors
without widening who may decide, and a request [replaced](examples/superseded-envelope.json)
by a newer one points at its successor. A [policy denial](examples/policy-denied-envelope.json)
names its rule, owner, and next step; the policy snapshot can name an external decision
point and its decision ID. A standing grant can name the [human approval that issued
it](examples/grant-issuing-envelope.json), lifecycles can carry W3C trace context, and
`network.egress` joins the action catalog.

[`tests/canonicalization.json`](tests/canonicalization.json) is a language-neutral
RFC 8785 corpus with exact canonical UTF-8 bytes and SHA-256 results. Use it to prove
that implementations in different languages bind the same document to the same hash.
[`tests/adversarial.json`](tests/adversarial.json) exercises deceptive identities,
display controls, metadata injection, redaction boundaries, and review tampering.

## Validate your own records

The reference validator checks your envelopes, standalone records, and audit exports
with the same rules it applies to this repository:

```bash
python3 scripts/validate_contracts.py --envelope out/envelope.json
python3 scripts/validate_contracts.py --envelope a.json --envelope b.json
python3 scripts/validate_contracts.py --record approval-record out/approval.json --json
python3 scripts/validate_contracts.py --audit-events out/audit.jsonl --audit-snapshot out/snapshot.json
```

Several envelopes are also checked as a set: one approval request per call, and one
action per idempotency key. Audit exports verify offline, including a range that
continues from a retained checkpoint hash. In CI, use the bundled action:

```yaml
- uses: renezander030/agent-approval-gate@v3.5.0
  with:
    envelopes: out/envelope.json
```

See [`docs/contracts.md`](docs/contracts.md#validating-your-own-records) for every option
and exit status.

## Optional passkey proof

Authenticated web approvals may carry a `webauthn-es256` signature. Its challenge is
the SHA-256 of the RFC 8785 canonical `ApprovalRecord` with `signatures` omitted, so
the passkey proof covers the exact action, payload, review snapshot, actor, decision,
and policy evidence. The conformance validator checks the challenge, origin, RP ID,
user-presence and user-verification flags, signature counter, P-256 key, and ES256
signature. See
[`examples/webauthn-approval-record.json`](examples/webauthn-approval-record.json).

The profile includes digest-addressed registration evidence, but independent trust
still depends on retaining that credential registration outside the platform being
audited. WebAuthn signs a challenge, not readable action text; the approval UI must
render the bound `ReviewSnapshot` immediately before invoking the passkey. The proof
does not independently establish that a platform-controlled browser rendered that
snapshot faithfully, so trusted client presentation remains a deployment boundary.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python scripts/generate_examples.py
.venv/bin/python -m unittest discover -s tests -v
```

## Optional external signer: Permission Protocol

An approval may carry a `pp-receipt-ed25519` signature: an authority receipt from
[Permission Protocol](https://permissionprotocol.com), whose signing key sits with the
issuer rather than with the platform running the gate. The gate sends the held action
with an idempotency key that binds the request, its pending revision and the
`action_hash`; the issuer signs it into the receipt, and the validator checks the
receipt offline against the issuer's published key and that binding. The verifier
accepts the issuer's own published vectors, including a live production receipt. See
[`integrations/permission_protocol/`](integrations/permission_protocol/) and
[`examples/permission-protocol-approval-record.json`](examples/permission-protocol-approval-record.json).

## n8n reference

[`examples/n8n-approval-workflow.json`](examples/n8n-approval-workflow.json) is an
importable wait-and-resume reference. Unlike a notification-only workflow, it calls a
real schema validator, persists validation and review evidence before notification,
accepts a signed callback, durably delivers the resolution, revalidates authority,
atomically consumes the approval, sends an idempotency key to the dispatcher, and
exports a complete audit snapshot on both success and refusal paths.

Configure these deployment-owned endpoints after import:

- `APPROVAL_VALIDATOR_URL` — validates the versioned schemas.
- `APPROVAL_GATE_URL` — stores requests and resolves/consumes callbacks atomically.
- `APPROVAL_AUDIT_URL` — appends and hash-links audit events.
- `APPROVAL_DISPATCH_URL` — deterministic side-effect endpoint.
- `APPROVAL_POLICY_ID` and `TG_APPROVER_CHAT_ID` — policy and approver routing.

The workflow deliberately does not embed a queue, database, validator, or dispatcher.
Those are trust-boundary components, not Code-node snippets. See
[`docs/n8n-reference.md`](docs/n8n-reference.md).

## What this repo is not

- Not a framework, SDK, CLI, daemon, hosted queue, or dispatcher.
- Not coupled to one LLM, orchestrator, approval channel, or protocol.
- Not a prompt-injection filter, rate limiter, budget engine, or ACL synchronization
  service.
- Not third-party-verifiable proof when the platform itself holds the signing key;
  use an external signer such as a Permission Protocol receipt for that.
- Not a WebAuthn UI, credential-registration service, or trust-anchor store.

See [`docs/architecture.md`](docs/architecture.md) for the threat model,
[`docs/framework-mapping.md`](docs/framework-mapping.md) for framework integration, and
[`docs/contracts.md`](docs/contracts.md) for canonicalization, lifecycle, and
compatibility rules.

## Related gates

- [skillgate](https://github.com/renezander030/skillgate) applies the deterministic-gate
  idea to the development finish line.

## Related work

- [HTTP If-Match and 412: stop stale agent writes after approval](https://gist.github.com/renezander030/383aa72aa2df60379f72e12b5602c09d) — atomic target-version checks preserve a newer human edit; includes a runnable HTTP race fixture.
- [Action-bound approval audit in SQLite (PAAN #15)](https://gist.github.com/renezander030/ad81c7a805a09a844983f881e2c487e5) — persistence errors block release; action/payload/target-version binding and revocation.
- [Tested automation reference examples](https://github.com/renezander030/automation-reference-examples) — offline fixtures for malformed hook input, uncertain queue dispatch, approval consumption and permission revocation.


- [Production AI Automation Notes #1: Agent Approval Gates](https://gist.github.com/renezander030/9069db775e494ffd2cdd5a09adf83add)
- [Claude Code with local LLMs](https://gist.github.com/renezander030/39249215616a095d74fe6c66b0348641)
- [Claude Code runtime rules](https://gist.github.com/renezander030/2898eb5f0100688f4197b5e493e156a2)
- [Context7 v2 enterprise GraphQL MCP pattern](https://gist.github.com/renezander030/83ad49aeffa5f8749325a2b19617823f)
- [fixclaw](https://github.com/renezander030/fixclaw)

MIT licensed. Maintained by [René Zander](https://github.com/renezander030).
