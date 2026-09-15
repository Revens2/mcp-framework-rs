# Changelog

Tout changement notable est documenté ici. Format inspiré de Keep a Changelog,
versionnage SemVer.

## [0.1.0] - 2026-09-15

### Ajouté
- Workspace Cargo `mcp-framework-rs` sur `rmcp =3.3.0` (pin exact) :
  `mcp-core` (bootstrap, lifecycle, shutdown, config, erreurs, protocole
  dual-ère 2025-11-25 / 2026-07-28), `mcp-http` (health/readiness, hardening,
  limites, proxy, request-id, timeouts), `mcp-auth` (Bearer, OAuth-AS minimal
  RFC8414/9728, consentement, politiques), `mcp-observe` (tracing JSON,
  redaction, correlation IDs), `mcp-gateway` (bridge client/upstream, routeur,
  testkit de contrat ancien/nouveau).
- 36 tests unitaires verts (`cargo test --workspace`).
- Exemples `minimal-server` (outil `ping`, stdio + streamable HTTP) et
  `minimal-gateway` (OAuth + politique + proxy).
- README, guide de migration (`MIGRATING.md`), licence MIT OR Apache-2.0,
  CI (fmt / clippy `-D warnings` / test / audit).
