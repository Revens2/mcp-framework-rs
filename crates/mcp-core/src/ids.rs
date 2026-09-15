//! Request/correlation IDs (UUID v7, triables par temps).

/// Nouvel identifiant de requête/corrélation.
pub fn request_id() -> String {
    uuid::Uuid::now_v7().to_string()
}

/// En-tête de corrélation propagé de bout en bout.
pub const CORRELATION_HEADER: &str = "x-request-id";
