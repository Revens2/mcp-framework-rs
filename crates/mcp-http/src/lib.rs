//! `mcp-http` — couche HTTP axum des serveurs/passerelles MCP.
//!
//! * [`health`] : routes `/health` (+ `/ready` quand un check est fourni).
//! * [`hardening`] : méthodes autorisées, limite de corps, durcissement des headers.
//! * [`proxy`] : primitives de relais transparent (listes d'en-têtes, filtre
//!   `tools/list` JSON + SSE, relais de flux) — miroir des passerelles Python.

pub mod hardening;
pub mod health;
pub mod proxy;
