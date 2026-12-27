# tautwire

[![CI](https://github.com/Swxblet/tautwire/actions/workflows/ci.yml/badge.svg)](https://github.com/Swxblet/tautwire/actions/workflows/ci.yml)

Cross-validates BIND9, Nginx, Docker Compose and `.env` configurations
against each other, simulates changes safely, and applies them atomically.
One binary, three interfaces over the same engine: CLI, TUI and MCP.

## The problem it solves

These four configuration domains fail **together**, usually in production:

| Code | Meaning |
|---|---|
| `PARSE-001` | A parser reports a syntax error |
| `CFG-001` | `include` / zone `file` / `env_file` points outside `--root` or to a missing file (include cycles included) |
| `DNS-001` | nginx `server_name` with no matching A/AAAA/CNAME record — including the classic missing-trailing-dot trap where BIND9 appends `$ORIGIN` |
| `NET-001` | `proxy_pass` to an undefined upstream, a port with no listener, or a Docker service with no published port |
| `NET-002` | Compose port published on all interfaces (reverse proxy ports 80/443 exempt) |
| `TLS-001` | Referenced TLS certificate or key missing under `--root` |
| `ENV-001` | `${VAR}` referenced with no definition and no default (`:?` escalates to error) |

`tautwire` reads the whole tree, cross-links every piece, reports with
byte-precise spans, and lets changes go through a plan pipeline: propose
(in-memory simulation with diff and before/after diagnostics) → apply
(backup + atomic write + external verification + automatic rollback) →
rollback (byte-for-byte restore).

## Build

```console
$ cargo build --release          # Rust 1.101 used in development (edition 2024)
```

Optional external verifiers, used when present and skipped cleanly when
not: `nginx`, `named-checkzone`, `named-checkconf`, `docker compose` (or
`podman compose`).

## Quickstart

```console
$ tautwire check --root fixtures/lab-broken
checked 6 files: 4 errors, 2 warnings
[ENV-001] Warning: service `backend` references variable `DB_PASS`, ...
   17 │       - DB_PASS=${DB_PASS}
    Help: define `DB_PASS` in the project .env ...
...
$ echo $?
1
```

Every seeded defect is annotated in the fixture files. The corrected
mirror `fixtures/lab-clean` reports zero findings.

The full change cycle, never touching the tree until you say so:

```console
$ tautwire --root my-lab --state-dir ~/.local/state/tautwire plan image-tag \
      --service backend --tag 0.9.0
$ tautwire --root my-lab --state-dir ~/.local/state/tautwire plan list
$ tautwire --root my-lab --state-dir ~/.local/state/tautwire apply plan-...   # asks y/N, or --yes
$ tautwire --root my-lab --state-dir ~/.local/state/tautwire rollback plan-...
```

CI outputs: `--format json` (summary + full diagnostics) and
`--format sarif` (SARIF 2.1.0). Topology export:
`tautwire graph --emit text|json|dot`.

Interactive: `tautwire tui` — four keyboard-driven views (topology with
connection panels, filterable diagnostics with numbered snippets, plan
creation forms, plan queue with colored diffs and y/N apply modals).

## Architecture

```text
crates/core   pure engine: typed IR with byte-precise spans, isolated
              parser adapters (nginx-lint-parser, hornet-bind9,
              serde-saphyr, manual .env), topology graph, cross-file
              rules, surgical byte-range patches, in-memory plan
              simulation. No I/O, no unwrap/expect.
crates/ops    the only layer allowed to touch disk and spawn processes:
              containment-checked loader, plan store, atomic writes,
              backups with automatic rollback, staging verifiers.
crates/app    the single `tautwire` binary: clap CLI (ariadne / JSON /
              SARIF), ratatui TUI, stdio JSON-RPC 2.0 MCP server.
```

All human prose is centralized per locale (`--lang en|es`, autodetected
from `LC_ALL`/`LANG`); codes, identifiers and contracts stay in English.

## Security model

| Subcommand | Reads `--root` | Writes under `--root` | Writes `state_dir` |
|---|---|---|---|
| `check`, `graph` | yes | never | no |
| `plan *` | yes | never | `pending_plans/` |
| `apply` | yes | **yes** — SHA-256 optimistic check, backup, atomic write, post-write verification, automatic rollback | `applied_plans/` |
| `rollback` | yes | yes — byte-for-byte restore from the intact backup | reads |
| `tui` | yes | only through `apply`/`rollback` confirmation modals | yes |
| `mcp` | yes | **never** — no tool can write under `--root` | `propose_changes` only |

Additional guarantees: `ChangeOp` is a closed, strictly validated enum
(line breaks, `;`, `{}`, path traversal, invalid Docker tags, out-of-range
TTLs and malformed URLs are rejected before anything happens); atomic
writes go temp file → `sync_all()` → `rename()`; backups always live
outside `/etc`; every subprocess is `Command::new(bin).args([...])` —
no shells anywhere; exit codes are `0` clean, `1` errors/blocked plan,
`2` operational.

## MCP configuration

```json
{
  "mcpServers": {
    "tautwire": {
      "command": "/usr/local/bin/tautwire",
      "args": ["mcp", "--root", "/etc"],
      "env": { "XDG_STATE_HOME": "/home/you/.local/state" }
    }
  }
}
```

Tool surface (closed by design): `inspect_topology`, `get_diagnostics`,
`list_services`, `read_config_summary`, `list_pending_plans`, `show_plan`,
and `propose_changes` — which validates, simulates, stores the plan in
`pending_plans/` and returns `plan_id`, `status`, `diff` and before/after
diagnostics. There is no `apply`, `rollback`, `write_file` or `exec` tool.

## Known limitations (v0.1.0)

- Managed domains are BIND9, Nginx, Docker Compose and `.env` only; no
  native package management (image tags are the version channel).
- `nginx -t` on staging resolves absolute `include` directives against
  the real filesystem, so staged checks cover the main file's syntax.
- Compose map-form `environment` degrades to block-level spans; the
  strict byte-exact path only covers list-form entries.
- Compose long-form port syntax (`published:`/`target:`) is ignored.
- TUI creation forms cover `image-tag`, `dns-record` and `proxy-route`.
- Apply/rollback happen through the CLI/TUI only, never through MCP.
- Missing external tools produce clean `Skipped` verifications.

License: MIT OR Apache-2.0.
