# mcp-framework-rs
Reusable Rust framework/runtime for shared MCP server concerns: transport, auth, observability, lifecycle, compatibility and migration tooling.

Built on `rmcp =3.17.0` (pin exact) + `axum` + `tokio` + `tower`.

## Crates

- `mcp-core` — bootstrap serveur, lifecycle/shutdown, config, erreurs,
  compatibilité protocole dual-ère (`2025-11-25` legacy / `2026-07-28` courant).
- `mcp-http` — `GET /health`, `GET /ready`, hardening (méthodes, taille corps,
  headers/proxy, `x-request-id`, timeouts), proxy avec réécriture
  `mcp-protocol-version`.
- `mcp-auth` — Bearer (statique constant-time + JWT HS256 + OAuth opaque),
  OAuth-AS minimal (authorize / token / register / revoke + discovery
  RFC8414/9728), consentement, politiques d'outils fail-closed.
  JWT : `mcp-auth::jwt` (parité `activity-mcp/oauth.py` : HS256, `iss`/`aud`/
  `exp` exigés, `scope`/`scp`, secret ≥ 32, coexistence via
  `BearerState::with_jwt`).
  Pont transition : `mcp-auth::filestore` (résolveur READ-ONLY d'`etat.json`
  Python — sessions existantes sans re-consentement, jamais de cache,
  jamais d'écriture, fail-closed ; `resource` optionnel parité vault).
- `mcp-observe` — tracing JSON, redaction des secrets, correlation IDs.
  Règle d'or : aucun `Authorization` ne doit atteindre les logs.
- `mcp-gateway` — bridge client/upstream, routeur gateway, **testkit de
  contrat** ancien/nouveau (diff zéro exigé avant bascule prod).

## Exemples

- `minimal-server` : un outil `ping`, stdio (`--stdio`) ou streamable HTTP
  (`--http 127.0.0.1:8080`, `GET /health`, `POST /mcp`).
- `minimal-gateway` : OAuth + politique + proxy (`DEMO_MCP_*`, port 8790).

## Vérifier

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

67 tests verts (dont JWT HS256 et pont fichier OAuth positifs/négatifs/contractuels). Smoke test :

```sh
minimal-server --http 127.0.0.1:18080 &
curl http://127.0.0.1:18080/health
# initialize -> tools/list -> tools/call ping, voir MIGRATING.md
```

## Migrer

Voir `MIGRATING.md` (baseline/canary/rollback/E2E) et `CHANGELOG.md`.
Licence : MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).
Aucun secret, IP privée ou hostname interne dans ce dépôt.

