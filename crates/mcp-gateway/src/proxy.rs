//! `ProxyMCP` : endpoint `/mcp` authentifié puis relayé vers l'upstream.
//!
//! Miroir de `ProxyMCP.__call__` (Python) :
//! * corps assemblé (limite appliquée par la couche axum ; 413 sinon) ;
//! * décision locale fail-closed ([`CallDecision`]) puis
//!   [`ToolPolicy::autoriser_call`] AVANT tout envoi upstream ;
//! * refus locaux en JSON-RPC sur HTTP 200 (mêmes codes) ;
//! * upstream joint en boucle locale (connect 5 s, 60 s sur POST) ;
//! * upstream indisponible → 502 JSON-RPC (sans détail interne) ;
//! * GET → relais de flux (SSE) morceau par morceau ;
//! * POST → réponse lue, `tools/list` filtrée sur les outils visibles, statut
//!   + en-têtes filtrés retransmis.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::Body,
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
};
use http::HeaderMap;

use mcp_auth::bearer::{json_response, TokenScopes};
use mcp_auth::policy::{decide_body, CallDecision, ToolPolicy};
use mcp_core::error::{self, codes};
use mcp_http::proxy as hp;

/// État partagé du handler `/mcp`.
pub struct McpState {
    pub proxy: ProxyMcp,
    pub policy: Arc<dyn ToolPolicy>,
}

impl Clone for McpState {
    fn clone(&self) -> Self {
        Self {
            proxy: self.proxy.clone(),
            policy: Arc::clone(&self.policy),
        }
    }
}

/// Proxy vers l'upstream MCP (client HTTP partagé).
#[derive(Clone)]
pub struct ProxyMcp {
    upstream: String,
    client: reqwest::Client,
}

impl ProxyMcp {
    pub fn new(upstream: &str) -> Result<Self, mcp_core::error::Error> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| mcp_core::error::Error::Upstream(e.to_string()))?;
        Ok(Self {
            upstream: upstream.trim_end_matches('/').to_string(),
            client,
        })
    }

    fn url(&self, path: &str, query: Option<&str>) -> String {
        match query {
            Some(q) if !q.is_empty() => format!("{}{}?{q}", self.upstream, path),
            _ => format!("{}{}", self.upstream, path),
        }
    }
}

/// Handler `/mcp` : suppose [`TokenScopes`] déjà injectés par le middleware Bearer.
pub async fn mcp_handler(State(state): State<McpState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let method = parts.method.clone();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().map(str::to_string);
    let scopes = parts
        .extensions
        .get::<TokenScopes>()
        .map(|s| s.0.clone())
        .unwrap_or_default();

    // Corps (POST/PUT/PATCH). La limite est appliquée par la couche axum.
    let mut body_bytes: Option<Vec<u8>> = None;
    if matches!(method, Method::POST | Method::PUT | Method::PATCH) {
        let bytes = match axum::body::to_bytes(body, hp_limit()).await {
            Ok(b) => b,
            Err(_) => {
                return json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    error::payload_too_large_body(),
                );
            }
        };
        if !bytes.is_empty() {
            match decide_body(&bytes) {
                CallDecision::ParseError => {
                    return json_response(
                        StatusCode::OK,
                        error::jsonrpc_error(
                            None,
                            codes::PARSE,
                            "corps JSON-RPC illisible (fail-closed)",
                        ),
                    );
                }
                CallDecision::BatchRejected => {
                    return json_response(
                        StatusCode::OK,
                        error::jsonrpc_error(
                            None,
                            codes::BATCH,
                            "requetes par lot non prises en charge",
                        ),
                    );
                }
                CallDecision::Nameless { id } => {
                    return json_response(
                        StatusCode::OK,
                        error::jsonrpc_error(
                            id.as_ref(),
                            codes::APP,
                            "tools/call sans nom d'outil (fail-closed)",
                        ),
                    );
                }
                CallDecision::Call { id, name } => {
                    if let Some(reason) = state.policy.autoriser_call(&name, &scopes) {
                        return json_response(
                            StatusCode::OK,
                            error::jsonrpc_error(id.as_ref(), codes::APP, &reason),
                        );
                    }
                }
                CallDecision::Passthrough => {}
            }
            body_bytes = Some(bytes.to_vec());
        }
    }

    forward(
        &state.proxy,
        &method,
        &path,
        query.as_deref(),
        &parts.headers,
        body_bytes,
        &state.policy,
        &scopes,
    )
    .await
}

fn hp_limit() -> usize {
    mcp_http::hardening::DEFAULT_MAX_BODY_BYTES
}

#[allow(clippy::too_many_arguments)]
async fn forward(
    proxy: &ProxyMcp,
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    body: Option<Vec<u8>>,
    policy: &Arc<dyn ToolPolicy>,
    scopes: &std::collections::HashSet<String>,
) -> Response {
    let outgoing = hp::forward_request_headers(headers);
    let mut builder = proxy.client.request(method.clone(), proxy.url(path, query));
    for (name, value) in outgoing.iter() {
        builder = builder.header(name, value);
    }
    if *method == Method::POST {
        builder = builder.timeout(Duration::from_secs(mcp_http::hardening::PROXY_TIMEOUT_SECS));
    }
    if let Some(b) = body {
        builder = builder.body(b);
    }
    let upstream = match builder.send().await {
        Ok(r) => r,
        Err(_) => {
            return json_response(
                StatusCode::BAD_GATEWAY,
                error::bad_gateway_body("HttpError"),
            );
        }
    };
    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let out_headers = hp::forward_response_headers(upstream.headers());

    if *method == Method::GET {
        // Relais de flux (SSE) : jamais bufferisé en entier.
        let stream = upstream.bytes_stream();
        let mut builder = Response::builder().status(status);
        for (name, value) in out_headers.iter() {
            builder = builder.header(name, value);
        }
        return builder
            .body(Body::from_stream(stream))
            .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response());
    }

    let content_type = out_headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut bytes = match upstream.bytes().await {
        Ok(b) => b.to_vec(),
        Err(_) => {
            return json_response(
                StatusCode::BAD_GATEWAY,
                error::bad_gateway_body("HttpError"),
            );
        }
    };
    if *method == Method::POST {
        let visibles = policy.visibles(scopes);
        bytes = hp::filter_tools_list(&bytes, &content_type, &visibles);
    }
    let mut builder = Response::builder().status(status);
    for (name, value) in out_headers.iter() {
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_url_shapes() {
        let p = ProxyMcp::new("http://127.0.0.1:3000/").unwrap();
        assert_eq!(p.url("/mcp", None), "http://127.0.0.1:3000/mcp");
        assert_eq!(p.url("/mcp", Some("a=1")), "http://127.0.0.1:3000/mcp?a=1");
    }
}
