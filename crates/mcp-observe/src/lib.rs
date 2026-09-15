//! `mcp-observe` — tracing structuré, redaction, correlation IDs.
//!
//! Règle d'or : aucun secret, jeton ou `Authorization` ne doit atteindre les logs.
//! [`redact`] est appliqué par les couches HTTP avant tout `tracing::*`.

use axum::{
    extract::Request,
    middleware::Next,
    response::{IntoResponse, Response},
};
use http::header::HeaderName;

/// Initialise tracing (JSON sur stdout, niveau via `RUST_LOG`, défaut `info`).
/// À appeler une seule fois au démarrage du binaire.
pub fn init(service: &str) {
    use tracing_subscriber::{fmt, prelude::*, EnvFilter};
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().json().with_target(false))
        .try_init();
    tracing::info!(service, "tracing initialise");
}

/// Masque une valeur sensible (garde préfixe court pour corrélation, jamais plus).
pub fn redact(value: &str) -> String {
    let v = value.trim();
    if v.len() <= 8 {
        return "***".to_string();
    }
    format!("{}***", &v[..4])
}

/// En-têtes à ne JAMAIS journaliser ni renvoyer tels quels.
pub const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

/// `true` si l'en-tête est sensible (comparaison insensible à la casse).
pub fn is_sensitive_header(name: &str) -> bool {
    SENSITIVE_HEADERS
        .iter()
        .any(|s| s.eq_ignore_ascii_case(name))
}

/// Middleware axum : garantit `x-request-id` (généré si absent) + span par requête.
pub async fn correlation_middleware(req: Request, next: Next) -> Response {
    let header = HeaderName::from_static("x-request-id");
    let id = req
        .headers()
        .get(&header)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(mcp_core::ids::request_id);
    let span = tracing::info_span!(
        "requete",
        request_id = %id,
        method = %req.method(),
        path = %req.uri().path(),
    );
    let _guard = span.enter();
    let mut res: Response = next.run(req).await.into_response();
    res.headers_mut().insert(
        header,
        id.parse()
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("invalid")),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_never_leaks() {
        assert_eq!(redact("abc"), "***");
        let long = "sk-live-0123456789abcdef";
        let r = redact(long);
        assert!(r.starts_with("sk-l"));
        assert!(!r.contains("0123"));
    }

    #[test]
    fn sensitive_headers_covered() {
        assert!(is_sensitive_header("Authorization"));
        assert!(is_sensitive_header("COOKIE"));
        assert!(!is_sensitive_header("content-type"));
    }
}
