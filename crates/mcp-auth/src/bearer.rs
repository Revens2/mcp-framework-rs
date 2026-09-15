//! Middleware Bearer : jeton statique CLI OU JWT HS256 OU OAuth opaque.
//!
//! Miroir du montage Python (`AuthenticationMiddleware` + `BearerAuthBackend` +
//! `RequireAuthMiddleware`) + parité `activity-mcp/oauth.py::verify_jwt` :
//! le jeton statique est comparé en temps constant, les JWT HS256 sont
//! vérifiés (signature, `exp`/`iss`/`aud`, portées `scope`/`scp`), les jetons
//! OAuth opaques sont résolus via le magasin (avec expiration), et les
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
use crate::jwt::JwtVerifier;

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
    /// Vérificateur JWT HS256 optionnel (`None` = JWT désactivé).
    pub jwt: Option<JwtVerifier>,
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
            jwt: self.jwt.clone(),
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
            jwt: None,
            required_scopes,
            resource_metadata_url,
        }
    }

    /// Variante avec JWT HS256 (coexistence statique OU JWT OU opaque).
    /// `jwt` désactivé (`None` ou `is_enabled()==false`) = comportement v0.1.
    pub fn with_jwt(
        static_bearer: StaticBearer,
        resolver: Arc<R>,
        jwt: Option<JwtVerifier>,
        required_scopes: Vec<String>,
        resource_metadata_url: String,
    ) -> Self {
        Self {
            static_bearer,
            resolver,
            jwt,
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

/// 401 avec `WWW-Authenticate` au format exact du Python
/// (`activity-mcp/server.py::_BearerAuthMiddleware._CHALLENGE`, même pattern
/// que les autres gateways) : sans lui, les connecteurs ne démarrent pas la
/// découverte OAuth (spec MCP Authorization).
fn unauthorized(resource_metadata_url: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            axum::http::header::WWW_AUTHENTICATE,
            format!(
                "Bearer error=\"invalid_token\", error_description=\"Authentication required\", resource_metadata=\"{resource_metadata_url}\""
            ),
        )],
        axum::Json(serde_json::json!({"error": "unauthorized"})),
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
    } else if let Some(scopes) = state
        .jwt
        .as_ref()
        .filter(|j| j.is_enabled())
        .and_then(|j| j.verify(&token))
    {
        scopes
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
    use crate::jwt::{JwtConfig, JwtVerifier};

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

    #[test]
    fn unauthorized_challenge_matches_python() {
        let res = unauthorized("https://mymcps.example/.well-known/oauth-protected-resource/t/mcp");
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let headers = res.headers();
        let challenge = headers["www-authenticate"].to_str().unwrap();
        assert!(challenge.contains("error=\"invalid_token\""), "{challenge}");
        assert!(
            challenge.contains("error_description=\"Authentication required\""),
            "{challenge}"
        );
        assert!(challenge.contains("resource_metadata=\"https://mymcps.example/.well-known/oauth-protected-resource/t/mcp\""), "{challenge}");
    }

    #[tokio::test]
    async fn jwt_coexists_with_static_and_opaque() {
        use axum::body::{to_bytes, Body};
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        struct Opaque;
        #[async_trait::async_trait]
        impl AccessTokenResolver for Opaque {
            async fn resolve(&self, token: &str) -> Option<(String, HashSet<String>)> {
                if token == "opaque-test-0123456789abcdef" {
                    Some((
                        "oauth-client".to_string(),
                        ["t:lecture".to_string()].into_iter().collect(),
                    ))
                } else {
                    None
                }
            }
        }

        // Secrets 100 % synthétiques.
        let secret = "synthetique-bearer-test-0123456789ab";
        let jwt = JwtVerifier::new(&JwtConfig {
            secret: secret.to_string(),
            issuer: "https://mymcps.example/oauth/t".to_string(),
            audience: "https://mymcps.example/t/mcp".to_string(),
        })
        .unwrap();
        let mk_state = || {
            BearerState::with_jwt(
                StaticBearer::new(&"s".repeat(32), "cli", &["t:lecture".to_string()]),
                Arc::new(Opaque),
                Some(jwt.clone()),
                vec!["t:lecture".to_string()],
                "https://mymcps.example/.well-known/oauth-protected-resource/t/mcp".to_string(),
            )
        };
        let mk_app = || {
            use axum::{middleware, routing::post, Router};
            Router::new()
                .route("/mcp", post(|| async { "ok" }))
                .route_layer(middleware::from_fn_with_state(
                    mk_state(),
                    bearer_middleware::<Opaque>,
                ))
        };

        // 1. statique OK.
        let res = mk_app()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", format!("Bearer {}", "s".repeat(32)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 2. JWT valide OK (scope suffisante).
        let tok = mint_for_test(secret);
        let res = mk_app()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", format!("Bearer {tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 3. JWT valide mais portée insuffisante -> 403 (fail-closed).
        let tok_noscope = mint_for_test_noscope(secret);
        let res = mk_app()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", format!("Bearer {tok_noscope}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 4. opaque OK.
        let res = mk_app()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer opaque-test-0123456789abcdef")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 5. inconnu -> 401 avec challenge Python + corps JSON.
        let res = mk_app()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer inconnu-0123456789abcdef")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let challenge = res.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .to_string();
        assert!(challenge.contains("invalid_token"));
        let body = to_bytes(res.into_body(), 1024).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"], "unauthorized");
    }

    fn mint_for_test(secret: &str) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims = serde_json::json!({
            "iss": "https://mymcps.example/oauth/t",
            "aud": "https://mymcps.example/t/mcp",
            "scope": "t:lecture",
            "iat": now, "exp": now + 3600,
        });
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    fn mint_for_test_noscope(secret: &str) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims = serde_json::json!({
            "iss": "https://mymcps.example/oauth/t",
            "aud": "https://mymcps.example/t/mcp",
            "scope": "autre:scope",
            "iat": now, "exp": now + 3600,
        });
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }
}
