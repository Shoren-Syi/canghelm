# Canghelm

A lightweight security design approach exploring module isolation, independent defense, limited AI agent permissions, and administrator control for small teams and individual developers. For reference only.

The [complete Chinese methodology](README.md) is the repository's integrated handbook: principles, architecture, information boundaries, authorization, defense lifecycle, deployment, and acceptance in one document. This English introduction and the specialist files describe the same method, rather than separate proposals.

**Contain risk through structural isolation. Reduce management cost through unified governance. Bound machine behavior through explicit authorization. Keep ultimate control with the administrator. Make every action justify its resource cost.**

[中文完整文档](README.md)

Canghelm explores a low-complexity security engineering approach (Bulkhead Security Governance) for small and micro businesses and individual developers with limited budgets, hardware, and security staffing. It is a **v0.5.0 methodology proposal**, not a full enterprise SOC or an autonomous AI repair system. For reference only; this is a design proposal, not a production security guarantee.

## Inspiration and principles

Watertight ship compartments assume that local damage can occur and limit its spread. Software should likewise isolate public interfaces from core data and privileges through real identities, credentials, processes, network rules, and data permissions. Code folders alone are not a security boundary. Necessary module communication is allowed; excessive infrastructure is not required.

The method combines **structure first, independent defense, unified governance, bounded machines, administrator sovereignty, and meaningful actions**. Its seven engineering rules are simplicity, structural isolation, minimum necessary dependencies, useful actions, multiple practical benefits where economical, actual verification, and provider independence.

**07 · Provider Independence:** foundational defense must not be tied to a single AI provider. If an AI service becomes unavailable, the system should first attempt an approved backup. If all AI services are unavailable, deterministic defenses must continue operating, including during failover. Switching providers preserves the same authorization, data boundaries, and shared budget; provider selection and failover timing remain implementation decisions.

Four governance principles organize the design:

1. **Module isolation:** separate business responsibilities and defense capabilities, with independently scoped execution identities.
2. **Unified governance:** converge events, status, policies, scheduling, audit, and administrator interaction without giving the AI all credentials or execution privileges.
3. **Bounded permissions:** an agent can invoke only registered, preauthorized defense actions, with checks enforced by the execution environment.
4. **Administrator-only ultimate control:** only the verified human administrator may grant, change, or revoke authority. An agent cannot inherit an administrator session.

## Minimal operation

Basic ingress defenses and deterministic rules run without AI. A separate processing layer emits filtered, validated, structured security events. Rules or an optional security agent can request bounded defense actions. Scoped executors independently validate the request and apply predefined controls, while events and outcomes feed a unified management view.

The agent may summarize status, explain actions, and request authorized rate limiting, temporary IP controls, or preset upstream defenses. It may not write or deploy defense code, modify business code, install tools, freely query business databases, decrypt logs, or expand its own permissions.

Routine agent input excludes raw attack bodies. **Dual-Box Security Information Isolation** separates automated events from detailed evidence:

- **Cryptographic Translation Bucket:** a non-intelligent, deterministic translator. It receives only predefined encrypted error information from administrator-approved modules through fixed interfaces and emits minimal structured output to preset destinations. It accepts no complete raw logs, performs no security analysis, opens no autonomous connections, expands no interfaces, and offers no arbitrary AI queries.
- **Restricted Evidence Vault:** stores complete logs and necessary original evidence independently. Ordinary business modules may append through authorized channels but cannot read, modify, or delete existing records. The security agent, bucket, and ordinary management components cannot read the vault. Only the administrator may access evidence through a dedicated channel after all required identity checks.

Translation and evidence storage remain separate. Write permission does not imply read permission. The agent receives only response-essential information and cannot enlarge its access. The bucket retains fixed interfaces, no AI or policy judgment, and no agent-callable tool. Underlying request–response is compatible with one-way business processing and does not permit arbitrary new connections. See the [dual-box mechanism](docs/dual-box.md) and [bucket contract](docs/cryptographic-bucket.md); both remain unimplemented.

Prompt injection requires a concrete path from attacker-controlled data through processing boundaries to the agent. Structured observations never grant authority, and detailed evidence must remain outside the AI analysis environment. This mechanism limits exposure and propagation, without an absolute security guarantee.

## Modes and administrator access

**Independent bilateral authorization and ultimate human control:** the agent normally has only pre-granted permissions. Every tool call beyond that scope requires administrator approval through a mechanism independent of the agent. Using protected local credentials, the administrator generates a one-time dynamic action authorization and completes bilateral verification with an independent authorization server. Only then does that mechanism issue a temporary grant to the tool execution layer, bounded by operation scope, target, and expiry. The agent cannot expand, renew, or delegate it; the independent execution layer checks every tool permission.

The administrator retains direct management and emergency takeover channels that do not pass through the agent. **AI may carry out authorized actions, but cannot be the source of authority for its own actions or the only path for human control.** The [action authorization design](docs/action-authorization.md) remains unimplemented; protocols and recovery details are open decisions.

Automatic mode executes within prior grants. Administrator mode provides a dedicated, nonpublic conversational interface for status questions and authorized management. Low-risk operations within existing scope do not require repetitive confirmations. New authority is granted through a protected administrator workflow, not through model interpretation alone.

The administrator entry requirements include local or controlled-network access, account and password, a local credential file, local dynamic-password verification, server-side credentials and dynamic verification, and mutual verification or challenge–response. All required conditions must pass before an administrator session is established. Exact protocols, credential formats, dynamic-password sources, and ordering remain **undecided**; there is no claim of a complete security proof. Mature cryptographic protocols should be used.

## Module trust, short sessions, and attack economics

Modules remain peers with distinct identities, no implicit internal trust, no shared administrator credentials, and no inherited elevated permissions. Cooperation uses preauthorized interfaces. The sole verified human administrator is the highest authority; normal business and preauthorized defenses do not depend on an online administrator process. Zero trust does not eliminate vulnerabilities.

Normal logout or window closure clears client state and requests server revocation. Server-side idle and absolute expiry handle lost notifications; polling, heartbeats, and refreshes do not renew idle time. Login does not grant tool authority: the existing bilateral action approval remains required. The small session model does not implement authentication, a real window, or grant issuance. See [session requirements](docs/admin-auth.md).

The economic objective is sustainable defense cost, higher boundary-crossing effort, and lower value from one compromise. Reuse existing controls; do not treat ordinary invalid requests as valid flow failures. Local timing and memory measurements and unverified deployment claims are separated in the [validation record](docs/validation.md). No new platform component is introduced.

## Adoption, evidence, and limits

The [cyclic verification and dynamic defense mechanism](docs/heartbeat-defense.md) checks predefined critical flows and security constraints outside the tested module. One valid failure immediately isolates that module without AI. The agent then schedules preauthorized defenses and related checks; the independent execution layer permits a first conditional recovery while retaining strengthened defenses. A recurrence during observation immediately re-isolates the module and locks it for human handling. The bucket only translates predefined results; the existing dual-box and authority boundaries remain unchanged.

Start on one machine with separate identities and permissions. Add a second machine or specialized storage, bandwidth, and compute nodes only when measurements justify it. Multi-cloud is optional; nearby regions do not imply a private network, low cost, automatic resilience, or security.

Documents distinguish **confirmed principles**, **suggested implementations**, and **open decisions**. See the [architecture](docs/architecture.md), [authentication requirements](docs/admin-auth.md), [permission matrix](docs/permissions.md), [event contracts](docs/events-and-actions.md), [adoption cases](docs/adoption.md), [related work](docs/related-work.md), and [acceptance criteria](docs/validation.md).

The [Python teaching model](examples/minimal/README.md) uses only the standard library and performs no real blocking, network calls, AI inference, authentication, or decryption:

```console
python examples/minimal/demo.py
python examples/minimal/heartbeat.py
python examples/minimal/sessions.py
python examples/minimal/measure_cost.py
python -m unittest discover -s examples/minimal -p "test_*.py" -v
```

Requires Python 3.11+. This in-process model does not prove deployment isolation or production safety. Administrator compromise, shared-host compromise, false detections, and upstream resource exhaustion remain material risks.

The project builds on established ideas rather than claiming their invention. MIT is the proposed repository-wide license; the rights holder must confirm attribution and license choice before publication. See [LICENSE](LICENSE) and [license guidance](docs/licensing.md). Repository: [Shoren-Syi/canghelm](https://github.com/Shoren-Syi/canghelm).
