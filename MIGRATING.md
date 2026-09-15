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
