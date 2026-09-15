//! `mcp-core` — fondations partagées des serveurs MCP Rust.
//!
//! * [`config`] : lecture/validation typée de l'environnement (miroir des
//!   règles des passerelles Python : issuer HTTPS, upstream en boucle locale,
//!   jeton statique ≥ 32 caractères).
//! * [`error`] : erreurs cohérentes + constructeurs de réponses JSON-RPC.
//! * [`ids`] : request/correlation IDs.
//! * [`lifecycle`] : graceful shutdown (Ctrl-C + SIGTERM).
//! * [`protocol`] : versions dual-ère 2025-11-25 / 2026-07-28 + helpers rmcp.

pub mod config;
pub mod error;
pub mod ids;
pub mod lifecycle;
pub mod protocol;
