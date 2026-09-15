//! `mcp-auth` — authentification et autorisation des passerelles MCP.
//!
//! * [`bearer`] : middleware Bearer (statique CLI + JWT HS256 + OAuth opaque).
//! * [`jwt`] : vérificateur JWT HS256 (parité `activity-mcp/oauth.py`).
//! * [`policy`] : politique d'outils fail-closed (`ToolPolicy`).
//! * [`consent`] : vérification PBKDF2 de la phrase de consentement.
//! * [`oauth`] : serveur d'autorisation OAuth (metadata RFC 8414 / ressource
//!   protégée RFC 9728, enregistrement dynamique, code à usage unique,
//!   rotation du rafraîchissement, révocation).

pub mod bearer;
pub mod consent;
pub mod filestore;
pub mod jwt;
pub mod oauth;
pub mod policy;
