//! Middleware Bearer : OAuth opaque OU jeton statique CLI.
//!
//! Miroir du montage Python (`AuthenticationMiddleware` + `BearerAuthBackend` +
//! `RequireAuthMiddleware`) : le jeton statique est comparé en temps constant,
//! les jetons OAuth sont résolus via le magasin (avec expiration), et les
//! portées du jeton VALIDÉ sont injectées dans les extensions de la requête.
//! La politique (`policy.rs`) ne lit QUE ces portées — jamais un en-tête client.

use std::{collections::HashSet, sync::Arc};

use axum::{
    body::Body,
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use zeroize::Zeroize;

use crate::consent::tokens_equal;

/// Portées d'un jeton validé, injectées dans `request.extensions`.
#[derive(Debug, Clone)]
pub struct TokenScopes(pub HashSet<String>);

impl TokenScopes {
    pub fn get(req: &Request) -> HashSet<String> {
        req.extensions()
            .get::<TokenScopes>()
            .map(|s| s.0.clone())
            .unwrap_or_default()
    }
}

/// Jeton statique CLI (zéroïsé à la destruction).
#[derive(Debug, Clone)]
pub struct StaticBearer {
    token: String,
    client_id: String,
    scopes: HashSet<String>,
}

impl StaticBearer {
    pub fn new(token: &str, client_id: &str, scopes: &[String]) -> Self {
        Self {
            token: token.to_string(),
            client_id: client_id.to_string(),
            scopes: scopes.iter().cloned().collect(),
        }
    }

    /// Vide = désactivé.
    pub fn is_enabled(&self) -> bool {
        !self.token.is_empty()
    }

    /// `Some((client_id, scopes))` si le jeton correspond (temps constant).
    pub fn verify(&self, candidate: &str) -> Option<(String, HashSet<String>)> {
        if self.is_enabled() && tokens_equal(candidate, &self.token) {
            Some((self.client_id.clone(), self.scopes.clone()))
        } else {
            None
        }
    }
}

impl Drop for StaticBearer {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// Résolution d'un jeton OAuth opaque (magasin, avec expiration).
#[async_trait::async_trait]
pub trait AccessTokenResolver: Send + Sync {
    async fn resolve(&self, token: &str) -> Option<(String, HashSet<String>)>;
}

/// État partagé du middleware.
pub struct BearerState<R> {
    pub static_bearer: StaticBearer,
    pub resolver: Arc<R>,
    /// Portées exigées sur la route (ex. `[lecture]`), après validation du jeton.
    pub required_scopes: Vec<String>,
    /// URL des métadonnées de ressource protégée (réponse 401 WWW-Authenticate).
    pub resource_metadata_url: String,
}

impl<R> Clone for BearerState<R> {
    fn clone(&self) -> Self {
        Self {
            static_bearer: self.static_bearer.clone(),
            resolver: Arc::clone(&self.resolver),
            required_scopes: self.required_scopes.clone(),
            resource_metadata_url: self.resource_metadata_url.clone(),
        }
    }
}

impl<R> BearerState<R> {
    pub fn new(
        static_bearer: StaticBearer,
        resolver: Arc<R>,
        required_scopes: Vec<String>,
        resource_metadata_url: String,
    ) -> Self {
        Self {
            static_bearer,
            resolver,
            required_scopes,
            resource_metadata_url,
        }
    }
}

/// Extrait le porteur `Authorization: Bearer …` (insensible à la casse du schéma).
pub fn extract_bearer(headers: &axum::http::HeaderMap) -> Option<String> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, token) = value.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    Some(token.to_string())
}

/// 401 avec `WWW-Authenticate` pointant vers la ressource protégée (RFC 9728).
fn unauthorized(resource_metadata_url: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            axum::http::header::WWW_AUTHENTICATE,
            format!("Bearer resource_metadata=\"{resource_metadata_url}\""),
        )],
        "Unauthorized",
    )
        .into_response()
}

/// 403 quand le jeton est valide mais sans la portée exigée.
fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, "Forbidden").into_response()
}

/// Middleware : valide le Bearer, injecte [`TokenScopes`], exige les portées.
pub async fn bearer_middleware<R>(
    State(state): State<BearerState<R>>,
    mut req: Request,
    next: Next,
) -> Response
where
    R: AccessTokenResolver,
{
    let Some(token) = extract_bearer(req.headers()) else {
        return unauthorized(&state.resource_metadata_url);
    };
    let scopes = if let Some((_, s)) = state.static_bearer.verify(&token) {
        s
    } else {
        match state.resolver.resolve(&token).await {
            Some((_, s)) => s,
            None => return unauthorized(&state.resource_metadata_url),
        }
    };
    if !state.required_scopes.iter().all(|s| scopes.contains(s)) {
        return forbidden();
    }
    req.extensions_mut().insert(TokenScopes(scopes));
    next.run(req).await.into_response()
}

/// Réponse JSON-RPC d'erreur avec le corps en JSON + statut HTTP donné.
pub fn json_response(status: StatusCode, body: serde_json::Value) -> Response {
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    Response::builder()
        .status(status)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_extraction_matrix() {
        let mut h = axum::http::HeaderMap::new();
        assert!(extract_bearer(&h).is_none());
        h.insert("authorization", "Bearer abc123".parse().unwrap());
        assert_eq!(extract_bearer(&h).as_deref(), Some("abc123"));
        h.insert("authorization", "BEARER xyz".parse().unwrap());
        assert_eq!(extract_bearer(&h).as_deref(), Some("xyz"));
        h.insert("authorization", "Basic abc".parse().unwrap());
        assert!(extract_bearer(&h).is_none());
    }

    #[test]
    fn static_bearer_constant_time_disabled_when_empty() {
        let b = StaticBearer::new("", "cli", &[]);
        assert!(!b.is_enabled());
        assert!(b.verify("nimporte-quoi").is_none());
        let b = StaticBearer::new(&"x".repeat(32), "cli", &["lecture".to_string()]);
        assert!(b.verify(&"y".repeat(32)).is_none());
        assert!(b.verify(&"x".repeat(32)).is_some());
    }
}
