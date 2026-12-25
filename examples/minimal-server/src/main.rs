//! Serveur MCP natif minimal : un outil `ping`, transport stdio ou HTTP.
//!
//! ```sh
//! minimal-server --stdio                # stdio (agents locaux)
//! minimal-server --http 127.0.0.1:8080  # streamable HTTP (nginx devant en prod)
//! ```

use std::borrow::Cow;
use std::sync::Arc;

use mcp_core::protocol;
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{ProtocolVersion, ServerCapabilities, ServerConfig},
    service::ServiceExt,
    tool, tool_handler, tool_router,
    transport::{io::stdio, streamable_http_server::tower::StreamableHttpService},
    ServerHandler,
};
use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Deserialize, JsonSchema)]
struct PingParams {
    /// Message à renvoyer (défaut : `pong`).
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Clone)]
struct MinimalServer;

#[tool_router]
impl MinimalServer {
    #[tool(description = "Renvoie le message reçu (santé fonctionnelle).")]
    async fn ping(&self, Parameters(p): Parameters<PingParams>) -> String {
        p.message.unwrap_or_else(|| "pong".to_string())
    }
}

#[tool_handler]
impl ServerHandler for MinimalServer {
    fn get_info(&self) -> ServerConfig {
        let mut capabilities = ServerCapabilities::builder().enable_tools().build();
        if let Some(tools) = capabilities.tools.as_mut() {
            tools.list_changed = Some(false);
        }
        protocol::server_info(
            "minimal-server",
            "0.1.0",
            Some("Serveur d'exemple du framework.".to_string()),
            capabilities,
        )
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        protocol::dual_era_versions()
    }
}

async fn serve_stdio() -> Result<(), Box<dyn std::error::Error>> {
    let service = MinimalServer.serve(stdio()).await?;
    tracing::info!("minimal-server: stdio pret");
    service.waiting().await?;
    Ok(())
}

async fn serve_http(addr: &str) -> Result<(), Box<dyn std::error::Error>> {
    use rmcp::transport::streamable_http_server::{
        session::local::LocalSessionManager, tower::StreamableHttpServerConfig,
    };
    let service = StreamableHttpService::new(
        || Ok(MinimalServer),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );
    let app = mcp_http::health::router("minimal-server", "/mcp").nest_service("/mcp", service);
    let app = mcp_http::hardening::harden(app, mcp_http::hardening::DEFAULT_MAX_BODY_BYTES);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(addr, "minimal-server: HTTP pret");
    axum::serve(listener, app)
        .with_graceful_shutdown(mcp_core::lifecycle::shutdown_signal())
        .await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    mcp_observe::init("minimal-server");
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--stdio") {
        return serve_stdio().await;
    }
    let addr = args
        .windows(2)
        .find(|w| w[0] == "--http")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    serve_http(&addr).await
}
