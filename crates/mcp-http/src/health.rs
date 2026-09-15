//! Routes `/health` et `/ready`.
//!
//! Contrat conservé des passerelles Python :
//! `{"status":"ok","service":"<nom>","mcp":"/mcp"}` sur GET /health.

use axum::{routing::get, Json, Router};
use serde_json::{json, Value};

/// Corps de santé standard.
pub fn health_body(service: &str, mcp_path: &str) -> Value {
    json!({"status": "ok", "service": service, "mcp": mcp_path})
}

async fn health_handler(
    axum::extract::State((service, mcp_path)): axum::extract::State<(String, String)>,
) -> Json<Value> {
    Json(health_body(&service, &mcp_path))
}

/// Routeur `/health` (+ `/ready` alias quand `ready_check` est `None`).
pub fn router(service: &str, mcp_path: &str) -> Router {
    let state = (service.to_string(), mcp_path.to_string());
    Router::new()
        .route("/health", get(health_handler))
        .route("/ready", get(health_handler))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_shape() {
        let app = router("calendar-mcp-gateway", "/mcp");
        let res = app
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["status"], "ok");
        assert_eq!(v["service"], "calendar-mcp-gateway");
        assert_eq!(v["mcp"], "/mcp");
    }
}
