<div align="center">

# Agent Policy Auditor & Capability Leaser

Time-bound HMAC-SHA256 capability leases, action verification, and manifest auditing for AI agents — local daemon on `127.0.0.1:8106` with a stdio Model Context Protocol server.

[![version](https://img.shields.io/badge/version-2.8.0-blue?style=flat-square)](package.json)
[![python](https://img.shields.io/badge/python-3.10%2B-blue?style=flat-square)](pyproject.toml)
[![license](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)
[![mcp](https://img.shields.io/badge/MCP-stdio-blue?style=flat-square)](src/agent_policy_auditor/mcp_server.py)

![Agent Policy Auditor Hero Banner](assets/hero-banner.svg)

</div>

| Daemon | Capability primitives | MCP tools | Dependencies |
| :--- | :--- | :--- | :--- |
| `127.0.0.1:8106` | 5 (`FS_READ`, `FS_WRITE`, `NET_EGRESS`, `SHELL_EXEC`, `TOKEN_BUDGET`) | 4 (`policy_lease_grant`, `policy_lease_verify`, `policy_lease_revoke`, `policy_audit_manifest`) | 0 (stdlib only) |

## 30-Second Quickstart

```bash
git clone https://github.com/1nc0gn30/agent-policy-auditor.git
cd agent-policy-auditor

# Start the REST API and web cockpit on 127.0.0.1:8106
python3 server.py --port 8106
# or:
PYTHONPATH=src python3 -m agent_policy_auditor.cli serve --host 127.0.0.1 --port 8106
```

Open `http://127.0.0.1:8106` in a browser. Status check: `agent-policy-auditor --status`.

## How It Fits Together

```mermaid
flowchart LR
    A[Agent runtime / MCP host / Browser cockpit] --> B[PolicyBroker<br/>SQLite WAL + HMAC-SHA256]
    B --> C[grant_lease: allowlist, TTL 1..86400s, budget]
    B --> D[verify_action: signature, scope, quota debit]
    B --> E[revoke: single, per-agent, all_agents]
    A --> F[ManifestAuditor<br/>SEC-001 to INJ-007]
    A --> G[ThreadingHTTPServer 127.0.0.1:8106]
    A --> H[stdio JSON-RPC 2.0 MCP server]
```

## What It Does

- **Capability broker (`PolicyBroker`)**: issues HMAC-SHA256 signed leases with TTL `1..86400s` and budget `$0..$100,000` across 5 primitives (`FS_READ`, `FS_WRITE`, `NET_EGRESS`, `SHELL_EXEC`, `TOKEN_BUDGET`).
- **Scope and quota checks**: normalizes filesystem targets with `posixpath.normpath`, rejects `..` segments and null bytes, applies segment-aware glob matching (`*` stays within `/`, `**` crosses directories), rejects negative/NaN/infinite costs, and signs `lease_id`, `agent_id`, `capability`, `target`, `granted_at`, `expires_at`, `max_budget_usd`.
- **SQLite WAL store and audit log**: leases, metrics, and `audit_events` in SQLite with `PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`, `PRAGMA foreign_keys=ON`, and `0600` permissions on `policy_leases.db` and `policy_secret.key`.
- **Manifest and prompt auditor (`ManifestAuditor`)**: scans JSON tool schemas, MCP manifests, and system prompts for hardcoded credentials (`SEC-001`), unsandboxed shell use (`EXEC-002`), unconstrained writes (`FS-003`), destructive or privileged commands (`DEST-004`), unfiltered egress (`NET-005`), wildcard scope grants (`SCOPE-006`), and injection or guardrail-evasion directives (`INJ-007`).
- **Revocation**: single lease, per-agent, or global (`all_agents: true`), with async event forwarding to Agent Flight Recorder (`127.0.0.1:8104/api/ingest`).
- **Local web cockpit**: light and dark themes with no external font requests, no `innerHTML` rendering, action verifier panel, audit event log, Attestation JSON / SIEM CEF export, and `?embed=1&theme=light|dark` framing (`public/index.html`).

## CLI

| Command | Purpose |
| :--- | :--- |
| `agent-policy-auditor --status` | Live daemon (`:8106`) or offline SQLite broker status |
| `agent-policy-auditor --json` | Same status as structured JSON |
| `agent-policy status --port 8106 --json` | Status against a specific port as JSON |
| `agent-policy lease grant --agent researcher_01 --cap FS_WRITE --target "/tmp/workspace/*" --duration 300 --budget 1.50 --json` | Grant a 300s write lease with a `$1.50` ceiling |
| `agent-policy lease verify --lease <lease_id> --cap FS_WRITE --target "/tmp/workspace/notes.md" --cost 0.05 --json` | Verify an action (exit `0` allowed, `1` denied) |
| `agent-policy lease revoke --lease <lease_id>` | Revoke one lease |
| `agent-policy lease revoke-all --all` | Revoke every lease across all agents |
| `agent-policy audit --file path/to/manifest.json --json` | Audit a manifest or prompt file, JSON output |
| `agent-policy-auditor-tui --status` / `--json` | Terminal monitor (live `:8106` polling, SQLite fallback) |
| `agent-policy-auditor mcp` | stdio JSON-RPC 2.0 Model Context Protocol server |

MCP tools served over stdio (`agent-policy-auditor mcp`): `policy_lease_grant`, `policy_lease_verify`, `policy_lease_revoke`, `policy_audit_manifest`. npm scripts (`package.json`): `start`, `serve`, `mcp`, `test`.

## REST API (`127.0.0.1:8106`)

Loopback `Host` allowlist, `Origin` check with `Vary: Origin` (`403 JSON` on mismatch), `1 MiB` POST cap (`413 JSON`), strict JSON validation (`400 JSON`).

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Web cockpit (`public/index.html`, `?embed=1&theme=light\|dark`) |
| `GET` | `/health`, `/api/health` | Health check (`status: "ok"`, `version: "2.8.0"`, `port`) |
| `GET` | `/api/status` | Broker status, uptime, key fingerprint, aggregate stats |
| `GET` | `/api/stats` | Counters (`active_leases_count`, `total_leases_granted`, `violations_blocked`, budget totals) |
| `GET` | `/api/leases` | Active leases with remaining TTL |
| `GET` | `/api/audit/events?limit=50` | Audit events (`LEASE_GRANTED`, `ACTION_ALLOWED`, `ACTION_DENIED`, `LEASE_REVOKED`, `KILLSWITCH_*`, `MANIFEST_AUDIT`) |
| `POST` | `/api/leases/grant` | Grant (`agent_id`, `capability`, `target`, `duration_sec`, `budget_usd`) |
| `POST` | `/api/leases/verify` | Verify (`lease_id`, `capability`, `target`, `cost_usd`) |
| `POST` | `/api/leases/revoke` | Revoke one (`lease_id`) |
| `POST` | `/api/leases/revoke_all` | Revoke per agent (`agent_id`) or global (`all_agents: true`) |
| `POST` | `/api/audit` | Audit (`name`, `manifest`) |

## Testing

```bash
PYTHONPATH=src python3 -m pytest -v tests
agent-policy-auditor --version
agent-policy-auditor --json
agent-policy-auditor-tui --json
```

## Repository Layout

<details>
<summary>Tree</summary>

```text
agent-policy-auditor/
├── assets/hero-banner.svg
├── bin/
│   ├── agent-policy
│   ├── agent-policy-auditor
│   └── agent-policy-auditor-tui
├── public/index.html
├── scripts/verify_ui.py
├── server.py
├── src/agent_policy_auditor/
│   ├── auditor.py
│   ├── broker.py
│   ├── cli.py
│   ├── mcp_server.py
│   └── web_cockpit.py
├── tests/
└── package.json
```

</details>

## Support & License

MIT License. See [LICENSE](LICENSE).

- **Zoth Studio dossier**: [https://zoth.nullai.tech/tools/agent-policy-auditor](https://zoth.nullai.tech/tools/agent-policy-auditor)
- **Repository**: [https://github.com/1nc0gn30/agent-policy-auditor](https://github.com/1nc0gn30/agent-policy-auditor)
- Engineered by **Neal Frazier Tech** (`@1nc0gn30`) • **NullAI Platform** ([https://nullai.tech](https://nullai.tech))
