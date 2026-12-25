# Changelog

Tout changement notable est documenté ici. Format inspiré de Keep a Changelog,
versionnage SemVer.

## [Non publié]

### Sécurité
- `rmcp` 3.3.0 → 3.17.0 : corrige RUSTSEC-2026-0461 (cache de schémas sans limite
  dans le transport HTTP, déni de service), 0457 et 0462.
- `jsonwebtoken` 9 → 10 (moteur `aws_lc_rs`, sans la caisse `rsa`, vulnérable).
  Compiler sous Windows sans NASM : `AWS_LC_SYS_PREBUILT_NASM=1`.

## [0.3.0] - 2026-09-15

### Ajouté
- `mcp-auth::filestore` : pont READ-ONLY vers `etat.json` des `MagasinOAuth`
  Python (transition : Python = authorization server / control-plane et
  source de vérité, Rust = data-plane). `FileStore` (résolveur opaque :
  existence + `expire_a` futur strict, portées retournées telles quelles,
  `expected_resource` optionnel) + `ChainedResolver` (mémoire OU fichier ;
  sans fichier = comportement v0.2 inchangé).
- `mcp-gateway` : `build_gateway_with_jwt_and_filestore` +
  `config::filestore_mount` (`<P>_OAUTH_ETAT` / `<P>_OAUTH_EXPECTED_RESOURCE`),
  `build_gateway` / `build_gateway_with_jwt` inchangés (pont désactivé).
- 13 tests nouveaux (positifs/négatifs, corruption, expiration, portées,
  révocation immédiate sans cache, concurrence lecture/écriture atomique,
  parité `resource` vault vs passerelles, passerelle E2E) : 67 tests verts.

### Notes (parité constatée, voir `MIGRATING.md §6`)
- Lecture à chaque requête, jamais de cache (révocation/rotation visible dès
  la requête suivante) ; jamais d'écriture (ni `etat.json`, ni `.lock`) ;
  fail-closed (absent/corrompu/incohérent = 401) ; aucun jeton en log
  (`Debug` redacté, aucun jeton stocké).
- `resource` : aucun des 6 services Python ne contrôle `resource` en pratique
  (les 5 passerelles montent `BearerAuthBackend` sans `resource_server_url` ;
  le vault pose `resource_server_url` mais pas `validate_token_resource`, donc
  le SDK transmet `None` — constaté sur le SDK installé + interop live).
  `expected_resource` reste un opt-in strict (testé) pour un futur
  durcissement, désactivé par défaut partout.
- Les jetons opaques n'embarquent ni `iss` ni `aud` : l'isolation par service
  vient du chemin `etat.json` configuré par service.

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
