//! Erreurs cohérentes + réponses JSON-RPC fail-closed.
//!
//! Codes repris des passerelles Python pour une comparaison contractuelle exacte :
//! `-32700` corps illisible, `-32600` batch refusé, `-32000` refus applicatif.

use serde_json::{json, Value};
use thiserror::Error;

/// Erreur du framework (jamais de secret dans les messages).
#[derive(Debug, Error)]
pub enum Error {
    #[error("configuration invalide : {0}")]
    Config(String),
    #[error("ecoute impossible : {0}")]
    Bind(String),
    #[error("upstream indisponible : {0}")]
    Upstream(String),
    #[error("authentification requise")]
    Unauthorized,
    #[error("acces refuse : {0}")]
    Forbidden(String),
    #[error("corps trop volumineux")]
    PayloadTooLarge,
    #[error("erreur interne")]
    Internal,
}

/// Codes JSON-RPC utilisés pour les refus locaux (fail-closed).
pub mod codes {
    pub const PARSE: i64 = -32700;
    pub const BATCH: i64 = -32600;
    pub const APP: i64 = -32_000;
}

/// Réponse d'erreur JSON-RPC 2.0 (statut HTTP 200, comme les passerelles).
pub fn jsonrpc_error(id: Option<&Value>, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.cloned().unwrap_or(Value::Null),
        "error": {"code": code, "message": message},
    })
}

/// Réponse 413 corps trop volumineux (enveloppe JSON-RPC, statut HTTP 413).
pub fn payload_too_large_body() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": {"code": codes::APP, "message": "Payload Too Large"},
    })
}

/// Réponse 502 upstream indisponible (jamais de détail interne).
pub fn bad_gateway_body(kind: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": {"code": codes::APP, "message": format!("upstream indisponible: {kind}")},
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_shape_matches_python_gateways() {
        let v = jsonrpc_error(None, codes::BATCH, "requetes par lot non prises en charge");
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["error"]["code"], -32600);
        assert!(v["id"].is_null());
    }
}
