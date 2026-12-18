# Canghelm

**Contain risk through structural isolation. Reduce management cost through unified governance. Bound machine behavior through explicit authorization. Keep ultimate control with the administrator.**

> **v0.5.0 Methodology Proposal** — design reference only, not a production security guarantee.
> Full English summary: [`docs/methodology-en.md`](docs/methodology-en.md) · Full Chinese handbook (16 chapters): [`docs/methodology-zh.md`](docs/methodology-zh.md)

[简体中文](README.md) · [Examples](examples/minimal/README.md) · [Validation](docs/validation.md)

## Overview & Status

Canghelm (**Bulkhead Security Governance**) targets small teams and solo developers without dedicated SOC teams. Assuming local modules can fail or be compromised, it limits blast radius via real privilege boundaries, deterministic baseline defenses, and bilateral human authorization.

| Status | Meaning | Current Scope |
| :--- | :--- | :--- |
| **Confirmed** | Non-negotiable boundaries | 4 governance principles, 7 engineering rules, dual-box isolation |
| **Suggested** | Minimal reference design | Stdlib Python in-process model ([`examples/minimal`](examples/minimal/README.md)) |
| **Open** | Unimplemented production details | Real auth, crypto bucket keys, OS/network isolation, real actuators |

## Core Governance Principles

1. **Module isolation:** Separate business logic, defense, translation, evidence, and admin into distinct execution identities.
2. **Dual-box information boundary:** Automated paths receive minimal structured events ([`docs/cryptographic-bucket.md`](docs/cryptographic-bucket.md)); full logs stay in a restricted evidence vault ([`docs/dual-box.md`](docs/dual-box.md)) readable only by the administrator.
3. **Bounded AI permissions:** An optional security agent can only request preauthorized actions; it cannot edit code, read raw logs, or expand privileges.
4. **Administrator sovereignty:** Unusual actions require independent bilateral approval ([`docs/action-authorization.md`](docs/action-authorization.md)); cyclic health probes ([`docs/heartbeat-defense.md`](docs/heartbeat-defense.md)) lock compromised modules for human takeover.

## Quickstart (In-Process Model)

Python 3.11+ standard library only (no real blocking, network calls, or crypto):

```bash
python examples/minimal/demo.py
python examples/minimal/heartbeat.py
python examples/minimal/sessions.py
python -m unittest discover -s examples/minimal -p "test_*.py" -v
```

## Documentation (`docs/`)

- **Architecture & Threat Model:** [architecture](docs/architecture.md) · [principles](docs/principles.md) · [design-status](docs/design-status.md) · [threat-model](docs/threat-model.md)
- **Auth & Contracts:** [admin-auth](docs/admin-auth.md) · [action-authorization](docs/action-authorization.md) · [permissions](docs/permissions.md) · [events-and-actions](docs/events-and-actions.md)
- **Adoption & Evidence:** [adoption](docs/adoption.md) · [validation](docs/validation.md) · [related-work](docs/related-work.md) · [licensing](docs/licensing.md)

License: [MIT](LICENSE) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md)
