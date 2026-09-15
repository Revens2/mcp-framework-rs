# Changelog

Tout changement notable est documenté ici. Format inspiré de Keep a Changelog,
versionnage SemVer.

## [0.2.0] - 2026-09-15

### Ajouté
- `mcp-auth::jwt` : vérificateur JWT HS256 configurable (parité
  `activity-mcp/activity_mcp/oauth.py::verify_jwt`) — `iss`/`aud`/`exp`
  exigés, `scope`/`scp`, secret ≥ 32 car., fail-closed, zéroïsé, `Debug`
  redacté. Coexistence statique OU JWT OU opaque via
  `BearerState::with_jwt` (`BearerState::new` inchangé = JWT désactivé).
- `mcp-gateway` : `build_gateway_with_jwt` + `config::jwt_config`
  (`<P>_JWT_SECRET` / `<P>_JWT_ISSUER` / `<P>_JWT_AUDIENCE`), `build_gateway`
  inchangé (sans JWT).
- 18 tests nouveaux (JWT positifs/négatifs/contractuels, coexistence Bearer,
  metadata, config env, passerelle JWT) : 54 tests verts au total.

### Modifié (parité gateways Python, voir `MIGRATING.md §5`)
- 401 `/mcp` : challenge exact Python
  `Bearer error="invalid_token", error_description="Authentication required",
  resource_metadata="<prm>"` + corps `{"error":"unauthorized"}` (avant :
  `Bearer resource_metadata="<prm>"` + texte).
- PRM RFC 9728 : ajout `bearer_methods_supported: ["header"]` (parité Python).
- AS RFC 8414 : `token_endpoint_auth_methods_supported` =
  `["none", "client_secret_post", "client_secret_basic"]` (parité
  `activity-mcp/oauth.py` ; les gateways SDK historiques annoncent sans
  `none` — ajout permissif documenté, fail-open exclu).

### Notes
- JWT valide mais portée insuffisante = 403 (valide, portée insuffisante) ;
  Python historique = 401 dans les deux cas. Les deux sont fail-closed ;
  401/403 documenté comme amélioration volontaire.
- Aucun secret/jeton dans logs/tests/docs (vecteurs synthétiques uniquement).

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
