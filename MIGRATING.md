# Migration des passerelles Python vers `mcp-framework-rs`

Stratégie : **une bascule prod à la fois**, avec baseline contractuelle,
canary sur port non public, rollback préparé et testé.

## 0. Baseline contractuelle (avant tout changement)

Par composant (gateway puis upstream) :
1. Capturer `initialize` (négociation de version), `tools/list`
   (noms + JSON Schemas), `resources/list`, `prompts/list` si présents.
2. Normaliser la version client `2026-07-28` → `2025-11-25` avant relais
   upstream (upstreams figés sur l'ère 2025) — voir `mcp-core::protocol`.
3. Archiver la baseline (JSON) pour le diff à zéro après migration.

Le testkit `mcp-gateway::testkit` compare ancien/nouveau
(`identical_lists_have_no_diff`, perte d'outil et changement de schéma
détectés) : **diff contrat zéro exigé** avant bascule.

## 1. Choisir natif vs adapter

- **Façades fines** (calendar-gateway, github-gateway) : réécrire en natif
  (`minimal-server` / `minimal-gateway` comme modèles).
- **Backends métier** (tasks, vault, orch, Astra) : adapter d'abord
  (`mcp-gateway::proxy` + `mcp-http::proxy` avec réécriture
  `mcp-protocol-version`), puis nativiser outil par outil.

## 2. Canary sans casser la prod

1. Brancher le nouveau binaire sur un **port loopback non public**
   (hors nginx), avec `static_token` ≥ 32 caractères et politique
   fail-closed (`TablePolicy` : inconnu → refusé).
2. Valider avec un client MCP officiel : `initialize` → `tools/list` →
   appel réel d'au moins un outil (+ resources/prompts si présents).
3. Comparer au baseline (diff zéro), vérifier `/health`, `/ready`,
   discovery OAuth RFC8414/9728, `x-request-id`, aucun secret en log
   (`mcp-observe::redact`).

## 3. Bascule atomique + rollback

1. Préparer le rollback (ancienne unit systemd + ancien port) **avant**
   la bascule et le tester (retour < 5 min).
2. Basculer nginx/systemd atomiquement, valider en live, observer
   (logs JSON, métriques) avant de passer au composant suivant.
3. Ordre : activity-mcp → calendar-gateway → github-gateway →
   tasks (gateway puis upstream) → vault (+contexte) → orch → Astra.

## 4. Points de vigilance

- `rmcp` ne fournit **pas** de serveur d'autorisation OAuth :
  utiliser `mcp-auth::oauth` (authorize/token/register/revoke +
  discovery) + consentement explicite.
- `ServerCapabilities` / `ToolsCapability` sont `#[non_exhaustive]` :
  construire via `ServerCapabilities::builder().enable_tools().build()`,
  jamais par littéral struct.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test --workspace` doivent rester verts.

## 5. Migrer v0.1.0 → v0.2.0 (JWT HS256, parité activity-mcp)

Compatible ascendant : sans changement, le comportement est v0.1
(JWT désactivé, opaque + statique seuls).

1. Monter la dépendance à `version = "0.2.0"` (ou `rev`/`tag v0.2.0`).
2. Optionnel — activer JWT HS256 (parité `activity-mcp/oauth.py`) :
   ```rust
   let jwt = mcp_gateway::config::jwt_config(&env); // None = désactivé
   let app = mcp_gateway::router::build_gateway_with_jwt(spec, jwt)?;
   ```
   ou bas niveau :
   ```rust
   let verifier = mcp_auth::jwt::JwtVerifier::new(&mcp_auth::jwt::JwtConfig {
       secret: secret.clone(), issuer: iss.into(), audience: aud.into(),
   })?; // Err si secret non vide < 32 (fail-closed)
   let state = mcp_auth::bearer::BearerState::with_jwt(static_bearer, store, Some(verifier), scopes, prm_url);
   ```
   Variables : `<P>_JWT_SECRET` (vide = désactivé, sinon ≥ 32),
   `<P>_JWT_ISSUER` (défaut = `<P>_ISSUER`),
   `<P>_JWT_AUDIENCE` (vide = désactivé). Secret en fichier 600,
   jamais en log (le framework ne journalise ni secret ni jeton).
3. Changements à anticiper (parité Python, fail-closed inchangé) :
   - 401 : challenge + corps JSON (voir CHANGELOG) — mettre à jour les
     assertions exactes si vous compariez l'ancien format.
   - PRM : `bearer_methods_supported: ["header"]` ajouté.
   - AS : `token_endpoint_auth_methods_supported` inclut désormais `none`.
   - JWT valide + portée insuffisante = 403 (Python historique = 401 ;
     les deux refusent, 403 est plus précis).
4. Vérifier : `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
   `cargo test --workspace`, diff contrat zéro canary vs prod, 401 fail-closed.

## 6. Migrer v0.2.0 → v0.3.0 (pont fichier OAuth, transition sans re-consentement)

Compatible ascendant : sans changement, le comportement est v0.2
(pont désactivé, opaque-mémoire + statique [+ JWT si câblé]).

Contexte : les 6 services opaques (calendar, tasks, vault, github, orch,
astra) stockent leurs jetons dans `etat.json` via `MagasinOAuth` (flock +
atomique, format commun — seules portées/chemins/noms clients diffèrent).
Python reste authorization server / control-plane ; Rust sert le data-plane
et accepte les sessions existantes via ce pont READ-ONLY.

1. Monter la dépendance à `version = "0.3.0"` (ou `rev`/`tag v0.3.0`).
2. Câbler le pont (exemple passerelle, sans contrôle `resource`) :
   ```rust
   let jwt = mcp_gateway::config::jwt_config(&env); // None = désactivé
   let mount = mcp_gateway::config::filestore_mount(&env); // None = désactivé
   let app = mcp_gateway::router::build_gateway_with_jwt_and_filestore(spec, jwt, mount)?;
   ```
   Variables : `<P>_OAUTH_ETAT` (chemin absolu `etat.json`, vide = désactivé),
   `<P>_OAUTH_EXPECTED_RESOURCE` (vide = aucun contrôle, parité observée des
   6 services — `validate_token_resource` n'est posé nulle part côté Python,
   donc aucun contrôle effectif ; posé = exige `resource` égale, opt-in
   strict pour un futur durcissement).
3. Règles d'exploitation (obligatoires) :
   - le binaire Rust tourne sous le MÊME utilisateur UNIX que le Python
     (fichiers `0600`) — sinon fail-closed (401 partout), jamais contourné ;
   - nginx : seul le plan données (`/x/mcp`) bascule vers Rust ; TOUT le plan
     OAuth (`/oauth/x/*`, PRM, AS) reste sur Python (DCR/refresh/consentement
     intacts) ;
   - le pont ne prend jamais le verrou `flock` et n'écrit jamais ;
     lecture à chaque requête (aucun jeton révoqué accepté).
4. Vérifier : `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
   `cargo test --workspace`, interop live accept/reject SANS afficher de jeton
   (script éphémère côté VPS, supprimé après : seul le verdict transite),
   diff contrat zéro, 401 fail-closed, rollback nginx prêt.
