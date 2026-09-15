//! `mcp-gateway` — passerelle OAuth transparente vers un upstream MCP.
//!
//! * [`config`] : environnement typé de la passerelle.
//! * [`proxy`] : `ProxyMCP` (relais + politique, miroir des passerelles Python).
//! * [`router`] : assemblage axum (santé, OAuth, `/mcp` authentifié, 404).
//! * [`testkit`] : comparaison contractuelle ancien vs nouveau serveur.

pub mod config;
pub mod proxy;
pub mod router;
pub mod testkit;
