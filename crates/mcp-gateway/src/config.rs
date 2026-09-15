//! Environnement typé d'une passerelle.
//!
//! Variables (préfixe par service, ex. `CALENDAR_MCP_*`) :
//! `<P>_ISSUER` (HTTPS requis), `<P>_UPSTREAM` (boucle locale requise),
//! `<P>_PORT`, `<P>_TOKEN` (vide ou ≥ 32), `<P>_TOKEN_SCOPES` (filtrées contre
//! les portées connues, défaut = lecture), `<P>_CONSENT_HASH` (empreinte PBKDF2),
//! `<P>_JWT_SECRET` (vide = JWT désactivé, sinon ≥ 32, jamais loggé),
//! `<P>_JWT_ISSUER` (défaut = `<P>_ISSUER`), `<P>_JWT_AUDIENCE` (vide = JWT
//! désactivé même si secret posé, fail-closed explicite).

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
    /// Secret JWT HS256 (vide = désactivé). Jamais loggé.
    pub jwt_secret: String,
    /// Issuer JWT attendu (défaut = `issuer`).
    pub jwt_issuer: String,
    /// Audience JWT attendue (vide = JWT désactivé).
    pub jwt_audience: String,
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
    let jwt_secret = env::optional(&format!("{prefix}_JWT_SECRET"), "");
    if !jwt_secret.is_empty() && jwt_secret.len() < 32 {
        return Err(Error::Config(format!(
            "{prefix}_JWT_SECRET trop court : 32 caracteres minimum (fail-closed)"
        )));
    }
    let jwt_issuer = env::optional(&format!("{prefix}_JWT_ISSUER"), &issuer);
    let jwt_audience = env::optional(&format!("{prefix}_JWT_AUDIENCE"), "");
    Ok(GatewayEnv {
        issuer,
        upstream,
        port,
        static_token,
        token_scopes,
        consent_hash,
        jwt_secret,
        jwt_issuer,
        jwt_audience,
    })
}

/// Construit la config JWT (`None` = JWT désactivé : secret vide ou audience vide).
pub fn jwt_config(env: &GatewayEnv) -> Option<mcp_auth::jwt::JwtConfig> {
    if env.jwt_secret.is_empty() || env.jwt_audience.is_empty() {
        return None;
    }
    Some(mcp_auth::jwt::JwtConfig {
        secret: env.jwt_secret.clone(),
        issuer: env.jwt_issuer.clone(),
        audience: env.jwt_audience.clone(),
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

    #[test]
    fn jwt_env_disabled_by_default_and_fail_closed_when_short() {
        std::env::set_var("JWT_MCP_ISSUER", "https://mymcps.example/oauth/t");
        std::env::set_var("JWT_MCP_UPSTREAM", "http://127.0.0.1:3000");
        std::env::remove_var("JWT_MCP_JWT_SECRET");
        std::env::remove_var("JWT_MCP_JWT_AUDIENCE");
        let env = from_prefix("JWT_MCP", 8790, "t:lecture", &["t:lecture"]).unwrap();
        assert!(jwt_config(&env).is_none());
        std::env::set_var("JWT_MCP_JWT_SECRET", "trop-court");
        std::env::set_var("JWT_MCP_JWT_AUDIENCE", "https://mymcps.example/t/mcp");
        assert!(from_prefix("JWT_MCP", 8790, "t:lecture", &["t:lecture"]).is_err());
        std::env::set_var(
            "JWT_MCP_JWT_SECRET",
            "synthetique-env-test-0123456789abcdef",
        );
        let env = from_prefix("JWT_MCP", 8790, "t:lecture", &["t:lecture"]).unwrap();
        let cfg = jwt_config(&env).unwrap();
        assert_eq!(cfg.issuer, "https://mymcps.example/oauth/t");
        assert_eq!(cfg.audience, "https://mymcps.example/t/mcp");
        for v in [
            "JWT_MCP_ISSUER",
            "JWT_MCP_UPSTREAM",
            "JWT_MCP_JWT_SECRET",
            "JWT_MCP_JWT_AUDIENCE",
        ] {
            std::env::remove_var(v);
        }
    }
}
