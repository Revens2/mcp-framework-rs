//! Passerelle transparente minimale : OAuth + politique + proxy.
//!
//! Variables : `DEMO_MCP_ISSUER=https://gw.example/oauth/demo`,
//! `DEMO_MCP_UPSTREAM=http://127.0.0.1:3000`, `DEMO_MCP_PORT=8790`,
//! `DEMO_MCP_TOKEN` (optionnel, ≥ 32 caractères), `DEMO_MCP_CONSENT_HASH`,
//! `DEMO_MCP_JWT_SECRET` (vide = JWT désactivé, sinon ≥ 32),
//! `DEMO_MCP_JWT_ISSUER` (défaut = issuer),
//! `DEMO_MCP_JWT_AUDIENCE` (vide = JWT désactivé).
//!
//! ```sh
//! DEMO_MCP_ISSUER=https://gw.example/oauth/demo DEMO_MCP_UPSTREAM=http://127.0.0.1:3000 \
//!   minimal-gateway
//! ```

use std::sync::Arc;

use mcp_auth::oauth::OAuthConfig;
use mcp_auth::policy::{TablePolicy, ToolClass};
use mcp_gateway::{config, router::GatewaySpec};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    mcp_observe_init();
    let env = config::from_prefix(
        "DEMO_MCP",
        8790,
        "demo:lecture",
        &["demo:lecture", "demo:ecriture"],
    )?;

    // Le métier reste ici (dépôt appelant), jamais dans le framework :
    // `manage-accounts` bloqué même en écriture, inconnu → fail-closed.
    let policy = Arc::new(TablePolicy::new(
        "demo:lecture",
        "demo:ecriture",
        &[
            ("ping", ToolClass::Read),
            ("echo", ToolClass::Write),
            ("manage-accounts", ToolClass::Blocked),
        ],
    ));

    let jwt = mcp_gateway::config::jwt_config(&env);
    let port = env.port;
    let spec = GatewaySpec {
        service: "demo-gateway".to_string(),
        required_scopes: vec!["demo:lecture".to_string()],
        policy,
        oauth: OAuthConfig {
            issuer: env.issuer,
            resource_url: "https://gw.example/demo/mcp".to_string(),
            resource_name: "Demo MCP (passerelle)".to_string(),
            default_scope: "demo:lecture".to_string(),
            valid_scopes: vec!["demo:lecture".to_string(), "demo:ecriture".to_string()],
            extra_submit_scopes: vec!["demo:ecriture".to_string()],
            consent_hash: env.consent_hash,
            static_client_id: "demo-cli-statique".to_string(),
        },
        static_token: env.static_token,
        static_token_scopes: env.token_scopes,
        static_client_id: "demo-cli-statique".to_string(),
        upstream: env.upstream,
        max_body_bytes: mcp_http::hardening::DEFAULT_MAX_BODY_BYTES,
        prm_alias_paths: vec!["/.well-known/oauth-protected-resource/demo/mcp".to_string()],
    };
    let app = mcp_gateway::router::build_gateway_with_jwt(spec, jwt)?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    tracing::info!(port, "demo-gateway prete (boucle locale uniquement)");
    axum::serve(listener, app)
        .with_graceful_shutdown(mcp_core::lifecycle::shutdown_signal())
        .await?;
    Ok(())
}

fn mcp_observe_init() {
    mcp_observe::init("demo-gateway");
}
