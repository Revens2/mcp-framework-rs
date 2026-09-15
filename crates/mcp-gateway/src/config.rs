//! Environnement typé d'une passerelle.
//!
//! Variables (préfixe par service, ex. `CALENDAR_MCP_*`) :
//! `<P>_ISSUER` (HTTPS requis), `<P>_UPSTREAM` (boucle locale requise),
//! `<P>_PORT`, `<P>_TOKEN` (vide ou ≥ 32), `<P>_TOKEN_SCOPES` (filtrées contre
//! les portées connues, défaut = lecture), `<P>_CONSENT_HASH` (empreinte PBKDF2).

use mcp_core::config as env;
use mcp_core::error::Error;

/// Configuration résolue d'une passerelle.
#[derive(Debug, Clone)]
pub struct GatewayEnv {
    pub issuer: String,
    pub upstream: String,
    pub port: u16,
    pub static_token: String,
    pub token_scopes: Vec<String>,
    pub consent_hash: String,
}

/// Résout l'environnement pour un préfixe (ex. `"CALENDAR_MCP"`).
pub fn from_prefix(
    prefix: &str,
    default_port: u16,
    read_scope: &str,
    valid_scopes: &[&str],
) -> Result<GatewayEnv, Error> {
    let issuer_raw = env::required(&format!("{prefix}_ISSUER"))?;
    let issuer = env::https_issuer(&issuer_raw, &format!("{prefix}_ISSUER"))?;
    let upstream_raw = env::required(&format!("{prefix}_UPSTREAM"))?;
    let upstream = env::loopback_upstream(&upstream_raw, &format!("{prefix}_UPSTREAM"))?;
    let port = env::port(&format!("{prefix}_PORT"), default_port)?;
    let token_raw = env::optional(&format!("{prefix}_TOKEN"), "");
    let static_token = env::static_token(&token_raw, &format!("{prefix}_TOKEN"))?;
    let wanted = env::optional(&format!("{prefix}_TOKEN_SCOPES"), read_scope);
    let mut token_scopes: Vec<String> = wanted
        .split_whitespace()
        .filter(|s| valid_scopes.contains(s))
        .map(str::to_string)
        .collect();
    if token_scopes.is_empty() {
        token_scopes.push(read_scope.to_string());
    }
    let consent_hash = env::optional(&format!("{prefix}_CONSENT_HASH"), "");
    Ok(GatewayEnv {
        issuer,
        upstream,
        port,
        static_token,
        token_scopes,
        consent_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_upstream() {
        std::env::set_var("TST_MCP_ISSUER", "https://mymcps.example/oauth/t");
        std::env::set_var("TST_MCP_UPSTREAM", "http://10.0.0.1:3000");
        let r = from_prefix("TST_MCP", 8790, "t:lecture", &["t:lecture"]);
        assert!(r.is_err());
        std::env::remove_var("TST_MCP_ISSUER");
        std::env::remove_var("TST_MCP_UPSTREAM");
    }
}
