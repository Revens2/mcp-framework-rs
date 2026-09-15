//! Durcissement HTTP : méthodes, taille, timeouts, fallback 404.
//!
//! Miroir de la spec nginx + passerelles : seules GET/HEAD/POST/DELETE/OPTIONS
//! atteignent les routes MCP ; tout le reste répond 404 (jamais d'info).

use axum::{
    extract::Request,
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};
use tower_http::limit::RequestBodyLimitLayer;

/// Méthodes autorisées sur les surfaces MCP (nginx coupe le reste en 444).
pub const ALLOWED_METHODS: &[Method] = &[
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::DELETE,
    Method::OPTIONS,
];

/// Rejette toute méthode hors liste (404, sans détail).
pub async fn method_guard(req: Request, next: Next) -> Response {
    if !ALLOWED_METHODS.contains(req.method()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    next.run(req).await.into_response()
}

/// 404 générique (fourre-tout, corps "Not Found" comme les passerelles).
pub async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "Not Found").into_response()
}

/// Applique les garde-fous à un routeur : méthodes + limite de corps + 404.
pub fn harden(router: Router, max_body_bytes: usize) -> Router {
    router
        .layer(middleware::from_fn(method_guard))
        .layer(RequestBodyLimitLayer::new(max_body_bytes))
        .fallback(not_found)
}

/// Garde-fou de corps par défaut : 5 Mo (comme les passerelles Python).
pub const DEFAULT_MAX_BODY_BYTES: usize = 5 * 1024 * 1024;

/// Timeout de lecture proxy : 60 s (nginx `proxy_read_timeout`).
pub const PROXY_TIMEOUT_SECS: u64 = 60;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    #[tokio::test]
    async fn rejects_disallowed_method() {
        let app = harden(
            Router::new().route("/mcp", axum::routing::get(|| async { "ok" })),
            1024,
        );
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/mcp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }
}
