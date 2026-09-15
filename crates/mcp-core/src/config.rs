//! Lecture/validation typée de l'environnement.
//!
//! Reproduit les règles des passerelles Python (`*_config()`) pour que la
//! migration conserve exactement les mêmes garde-fous :
//! issuer OAuth en HTTPS, upstream en HTTP boucle locale, jeton ≥ 32 caractères.

use std::env;

use crate::error::Error;

/// Variable requise, non vide (espaces rognés, `/` finaux rognés).
pub fn required(name: &str) -> Result<String, Error> {
    let v =
        env::var(name).map_err(|_| Error::Config(format!("{name} absent de l'environnement")))?;
    let v = v.trim().trim_end_matches('/').to_string();
    if v.is_empty() {
        return Err(Error::Config(format!("{name} absent de l'environnement")));
    }
    Ok(v)
}

/// Variable optionnelle (défaut si absente ou vide).
pub fn optional(name: &str, default: &str) -> String {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

/// Port d'écoute (défaut si absent).
pub fn port(name: &str, default: u16) -> Result<u16, Error> {
    let raw = optional(name, &default.to_string());
    raw.parse::<u16>()
        .map_err(|_| Error::Config(format!("{name} n'est pas un port valide: {raw}")))
}

/// Issuer OAuth : HTTPS obligatoire.
pub fn https_issuer(raw: &str, var: &str) -> Result<String, Error> {
    if raw.starts_with("https://") {
        Ok(raw.to_string())
    } else {
        Err(Error::Config(format!("{var} doit etre en HTTPS")))
    }
}

/// Upstream : HTTP boucle locale uniquement (jamais d'egress direct).
pub fn loopback_upstream(raw: &str, var: &str) -> Result<String, Error> {
    let ok = raw.starts_with("http://127.0.0.1:")
        || raw.starts_with("http://localhost:")
        || raw.starts_with("http://[::1]:");
    if ok {
        Ok(raw.trim_end_matches('/').to_string())
    } else {
        Err(Error::Config(format!(
            "{var} doit etre en HTTP (boucle locale)"
        )))
    }
}

/// Jeton statique : vide (= désactivé) ou ≥ 32 caractères.
pub fn static_token(raw: &str, var: &str) -> Result<String, Error> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw.len() < 32 {
        return Err(Error::Config(format!(
            "{var} trop court : 32 caracteres minimum"
        )));
    }
    Ok(raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuer_rejects_plain_http() {
        assert!(https_issuer("http://x/", "V").is_err());
        assert_eq!(
            https_issuer("https://mymcps.example/", "V").unwrap(),
            "https://mymcps.example/"
        );
    }

    #[test]
    fn upstream_rejects_public_host() {
        assert!(loopback_upstream("https://127.0.0.1:1", "V").is_err());
        assert!(loopback_upstream("http://10.0.0.1:3000", "V").is_err());
        assert!(loopback_upstream("http://127.0.0.1:3000/", "V").is_ok());
    }

    #[test]
    fn token_length_rule() {
        assert!(static_token("", "V").unwrap().is_empty());
        assert!(static_token("court", "V").is_err());
        assert_eq!(static_token(&"x".repeat(32), "V").unwrap().len(), 32);
    }
}
