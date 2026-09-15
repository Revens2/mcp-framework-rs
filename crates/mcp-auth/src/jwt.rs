//! Vérificateur JWT HS256 — parité avec `activity-mcp/activity_mcp/oauth.py`.
//!
//! Sémantique Python reproduite (`verify_jwt`, `_mint_access`) :
//! * HS256 uniquement, secret ≥ 32 caractères (fichier 600 côté prod),
//!   fail-closed au démarrage si absent/trop court quand JWT activé ;
//! * claims exigés : `iss` == issuer configuré,
//!   `aud` == audience/resource configurée (chaîne ou liste contenant),
//!   `exp` présent et valide, `iat` toléré ;
//! * `scope` (chaîne séparée par espaces, `scp` accepté en repli) ;
//! * jamais d'exception vers l'appelant (`None` = invalide), jamais de
//!   secret/jeton dans les logs (`Debug` redacté, secret zéroïsé).
//!
//! Coexistence : le middleware Bearer accepte jeton statique OU JWT OU
//! opaque (magasin). Un JWT valide mais sans la portée exigée donne 403
//! (jeton valide, portée insuffisante) ; un JWT invalide donne 401, comme
//! un Bearer inconnu. Le Python historique répond 401 dans les deux cas ;
//! les deux sont fail-closed (refus), la distinction 401/403 est documentée
//! comme amélioration volontaire (spec OAuth : 403 = portée insuffisante).

use std::collections::HashSet;

use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Longueur minimale du secret HS256 quand JWT activé (parité Python : 32).
pub const MIN_SECRET_LEN: usize = 32;

/// Erreur de configuration (fail-closed au démarrage).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtError {
    /// Secret activé mais trop court (< 32 car.).
    SecretTooShort,
}

impl std::fmt::Display for JwtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretTooShort => write!(
                f,
                "secret JWT trop court (<32 car.), refuse de servir JWT (fail-closed)"
            ),
        }
    }
}

impl std::error::Error for JwtError {}

/// Configuration JWT d'un service (issuer/audience/scopes au sens Python).
#[derive(Debug, Clone)]
pub struct JwtConfig {
    /// Secret HS256 (vide = JWT désactivé, coexistence statique/opaque seule).
    pub secret: String,
    /// Issuer HTTPS public (ex. `https://mymcps.example/oauth/activity`).
    pub issuer: String,
    /// Audience / resource protégée (ex. `https://mymcps.example/activity/mcp`).
    pub audience: String,
}

/// Vérificateur HS256 configuré (secret zéroïsé à la destruction).
pub struct JwtVerifier {
    secret: String,
    issuer: String,
    audience: String,
}

impl Clone for JwtVerifier {
    fn clone(&self) -> Self {
        Self {
            secret: self.secret.clone(),
            issuer: self.issuer.clone(),
            audience: self.audience.clone(),
        }
    }
}

impl Drop for JwtVerifier {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl std::fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtVerifier")
            .field("secret", &"REDACTED")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .finish()
    }
}

/// Claims minimaux lus (champs inconnus ignorés).
#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    #[serde(default)]
    iss: Option<String>,
    #[serde(default)]
    aud: Option<serde_json::Value>,
    #[serde(default)]
    exp: Option<i64>,
    #[serde(default)]
    scope: Option<ScopeClaim>,
    #[serde(default)]
    scp: Option<ScopeClaim>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum ScopeClaim {
    SpaceSeparated(String),
    List(Vec<String>),
}

impl ScopeClaim {
    fn to_set(&self) -> HashSet<String> {
        match self {
            Self::SpaceSeparated(s) => s.split_whitespace().map(str::to_string).collect(),
            Self::List(v) => v
                .iter()
                .flat_map(|s| s.split_whitespace())
                .map(str::to_string)
                .collect(),
        }
    }
}

impl JwtVerifier {
    /// Construit le vérificateur. `secret` vide = désactivé (`is_enabled()==false`).
    /// Secret non vide < 32 car. = `Err(SecretTooShort)` (fail-closed).
    pub fn new(config: &JwtConfig) -> Result<Self, JwtError> {
        if config.secret.is_empty() {
            return Ok(Self {
                secret: String::new(),
                issuer: config.issuer.clone(),
                audience: config.audience.clone(),
            });
        }
        if config.secret.len() < MIN_SECRET_LEN {
            return Err(JwtError::SecretTooShort);
        }
        Ok(Self {
            secret: config.secret.clone(),
            issuer: config.issuer.clone(),
            audience: config.audience.clone(),
        })
    }

    /// `false` quand secret vide (coexistence statique/opaque seule).
    pub fn is_enabled(&self) -> bool {
        !self.secret.is_empty()
    }

    /// Vérifie signature HS256 + `exp` + `iss` + `aud`, retourne les portées
    /// (`scope` puis `scp`). `None` = invalide (jamais d'exception, rien loggé).
    pub fn verify(&self, token: &str) -> Option<HashSet<String>> {
        if !self.is_enabled() || token.is_empty() {
            return None;
        }
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;
        // Parité stricte Python (PyJWT, leeway 0) : aucune tolérance d'horloge.
        validation.leeway = 0;
        // `exp` exigé ; `iss`/`aud` vérifiés manuellement (types souples :
        // chaîne ou liste) pour parité stricte avec le Python.
        validation.required_spec_claims = ["exp".to_string()].into_iter().collect();
        validation.validate_aud = false;
        validation.iss = None;
        let key = DecodingKey::from_secret(self.secret.as_bytes());
        let data = jsonwebtoken::decode::<Claims>(token, &key, &validation).ok()?;
        let claims = data.claims;
        // `iss` exigé et égal (parité `issuer=ISSUER`).
        if claims.iss.as_deref() != Some(self.issuer.as_str()) {
            return None;
        }
        // `aud` exigé et égal/contenant (parité `audience=RESOURCE`).
        if !aud_contains(&claims.aud, &self.audience) {
            return None;
        }
        // Portées : `scope` d'abord, `scp` en repli (compatibilité).
        let mut scopes = HashSet::new();
        if let Some(s) = claims.scope.as_ref() {
            scopes.extend(s.to_set());
        } else if let Some(s) = claims.scp.as_ref() {
            scopes.extend(s.to_set());
        }
        Some(scopes)
    }
}

fn aud_contains(aud: &Option<serde_json::Value>, expected: &str) -> bool {
    match aud {
        None => false,
        Some(serde_json::Value::String(s)) => s == expected,
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s == expected)),
        _ => false,
    }
}

/// Émet un JWT HS256 de test (tests uniquement, secret synthétique).
/// `ttl_s` en secondes depuis maintenant ; `scopes` jointes par espaces.
#[cfg(any(test, feature = "test-utils"))]
pub fn mint_test_token(
    secret: &str,
    issuer: &str,
    audience: &str,
    scopes: &[&str],
    ttl_s: i64,
) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let claims = serde_json::json!({
        "iss": issuer,
        "aud": audience,
        "scope": scopes.join(" "),
        "iat": now,
        "exp": now + ttl_s,
    });
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(Algorithm::HS256),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Secrets 100 % synthétiques, jamais des secrets prod (règle d'or).
    const SECRET: &str = "synthetique-test-0123456789abcdef-32+";
    const ISSUER: &str = "https://mymcps.example/oauth/activity";
    const AUD: &str = "https://mymcps.example/activity/mcp";

    fn verifier() -> JwtVerifier {
        JwtVerifier::new(&JwtConfig {
            secret: SECRET.to_string(),
            issuer: ISSUER.to_string(),
            audience: AUD.to_string(),
        })
        .unwrap()
    }

    fn mint(scopes: &[&str], ttl_s: i64) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims = serde_json::json!({
            "iss": ISSUER,
            "aud": AUD,
            "scope": scopes.join(" "),
            "iat": now,
            "exp": now + ttl_s,
        });
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap()
    }

    fn mint_raw(payload: serde_json::Value, secret: &str) -> String {
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::HS256),
            &payload,
            &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    #[test]
    fn disabled_when_empty() {
        let v = JwtVerifier::new(&JwtConfig {
            secret: String::new(),
            issuer: ISSUER.to_string(),
            audience: AUD.to_string(),
        })
        .unwrap();
        assert!(!v.is_enabled());
        assert!(v.verify("nimporte-quoi").is_none());
    }

    #[test]
    fn rejects_short_secret_fail_closed() {
        let r = JwtVerifier::new(&JwtConfig {
            secret: "trop-court".to_string(),
            issuer: ISSUER.to_string(),
            audience: AUD.to_string(),
        });
        assert_eq!(r.unwrap_err(), JwtError::SecretTooShort);
    }

    #[test]
    fn accepts_valid_token_with_scope() {
        let v = verifier();
        let tok = mint(&["activity:read"], 3600);
        let scopes = v.verify(&tok).unwrap();
        assert!(scopes.contains("activity:read"));
    }

    #[test]
    fn rejects_wrong_secret() {
        let v = verifier();
        let tok = mint_raw(
            serde_json::json!({"iss": ISSUER, "aud": AUD, "scope": "activity:read",
                "exp": 9_999_999_999i64}),
            "autre-secret-synthetique-0123456789ab",
        );
        assert!(v.verify(&tok).is_none());
    }

    #[test]
    fn rejects_wrong_issuer() {
        let v = verifier();
        let tok = mint_raw(
            serde_json::json!({"iss": "https://evil.example/oauth/x", "aud": AUD,
                "scope": "activity:read", "exp": 9_999_999_999i64}),
            SECRET,
        );
        assert!(v.verify(&tok).is_none());
    }

    #[test]
    fn rejects_wrong_audience() {
        let v = verifier();
        let tok = mint_raw(
            serde_json::json!({"iss": ISSUER, "aud": "https://evil.example/x",
                "scope": "activity:read", "exp": 9_999_999_999i64}),
            SECRET,
        );
        assert!(v.verify(&tok).is_none());
    }

    #[test]
    fn accepts_audience_list_containing_expected() {
        let v = verifier();
        let tok = mint_raw(
            serde_json::json!({"iss": ISSUER, "aud": [AUD, "https://extra.example"],
                "scope": "activity:read", "exp": 9_999_999_999i64}),
            SECRET,
        );
        assert!(v.verify(&tok).is_some());
    }

    #[test]
    fn rejects_expired_and_missing_exp() {
        let v = verifier();
        assert!(v.verify(&mint(&["activity:read"], -10)).is_none());
        let tok = mint_raw(
            serde_json::json!({"iss": ISSUER, "aud": AUD, "scope": "activity:read"}),
            SECRET,
        );
        assert!(v.verify(&tok).is_none());
    }

    #[test]
    fn rejects_missing_iss_aud_and_garbage() {
        let v = verifier();
        for tok in [
            mint_raw(
                serde_json::json!({"aud": AUD, "scope": "x", "exp": 9_999_999_999i64}),
                SECRET,
            ),
            mint_raw(
                serde_json::json!({"iss": ISSUER, "scope": "x", "exp": 9_999_999_999i64}),
                SECRET,
            ),
            "pas-un-jwt".to_string(),
            String::new(),
        ] {
            assert!(v.verify(&tok).is_none(), "tok={tok}");
        }
    }

    #[test]
    fn rejects_tampered_signature() {
        let v = verifier();
        let mut tok = mint(&["activity:read"], 3600);
        tok.push('x');
        assert!(v.verify(&tok).is_none());
    }

    #[test]
    fn contract_parity_activity_vectors() {
        // Vecteur contractuel : la sémantique Python (iss/aud/scope/exp/HS256)
        // est exigée ; le détail du scope se vérifie côté middleware (403).
        let v = verifier();
        let tok = mint(&["activity:read extra:scope"], 3600);
        let scopes = v.verify(&tok).unwrap();
        assert!(scopes.contains("activity:read"));
        assert!(scopes.contains("extra:scope"));
        // Sans scope : token structurellement valide, portées vides
        // (le middleware répondra 403 sur route à portée exigée).
        let tok = mint(&[], 3600);
        assert!(v.verify(&tok).unwrap().is_empty());
    }

    #[test]
    fn debug_redacts_secret() {
        let v = verifier();
        let dbg = format!("{v:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains(SECRET));
    }
}
