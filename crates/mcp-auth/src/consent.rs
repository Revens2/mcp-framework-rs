//! Phrase de consentement : PBKDF2-HMAC-SHA256, format
//! `pbkdf2:{iterations}:{sel_hex}:{empreinte_hex}` (600 000 itérations, sel 16 o).
//! Comparaison en temps constant. Miroir de `oauth.verifier_phrase` (Python).

use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;

/// Itérations par défaut (identiques aux passerelles Python).
pub const DEFAULT_ITERATIONS: u32 = 600_000;
/// Taille du sel en octets.
pub const SALT_LEN: usize = 16;

/// Empreinte d'une phrase (sel aléatoire). Format `pbkdf2:iter:sel:hash`.
pub fn hash_phrase(phrase: &str) -> String {
    use rand::RngCore;
    let mut salt = vec![0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    hash_phrase_with_salt(phrase, &salt, DEFAULT_ITERATIONS)
}

/// Empreinte avec sel et itérations explicites (tests, rotation).
pub fn hash_phrase_with_salt(phrase: &str, salt: &[u8], iterations: u32) -> String {
    let mut out = vec![0u8; 32];
    pbkdf2_hmac::<Sha256>(phrase.as_bytes(), salt, iterations, &mut out);
    format!("pbkdf2:{iterations}:{}:{}", hex_of(salt), hex_of(&out))
}

/// Vérifie une phrase contre une empreinte. `false` sur tout format invalide.
pub fn verify_phrase(phrase: &str, encoded: &str) -> bool {
    let parts: Vec<&str> = encoded.split(':').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2" {
        return false;
    }
    let (Ok(iterations), Ok(salt), Ok(expected)) = (
        parts[1].parse::<u32>(),
        hex_to_bytes(parts[2]),
        hex_to_bytes(parts[3]),
    ) else {
        return false;
    };
    if iterations == 0 || salt.is_empty() || expected.len() != 32 {
        return false;
    }
    let mut out = vec![0u8; 32];
    pbkdf2_hmac::<Sha256>(phrase.as_bytes(), &salt, iterations, &mut out);
    constant_time_eq(&out, &expected)
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_to_bytes(s: &str) -> Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 {
        return Err(());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ()))
        .collect()
}

/// Comparaison en temps constant (pas de court-circuit sur le contenu).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Comparaison constante de jetons opaques (miroir `hmac.compare_digest`).
pub fn tokens_equal(a: &str, b: &str) -> bool {
    constant_time_eq(a.as_bytes(), b.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_wrong_phrase() {
        let h = hash_phrase("ma phrase de consentement");
        assert!(h.starts_with("pbkdf2:600000:"));
        assert!(verify_phrase("ma phrase de consentement", &h));
        assert!(!verify_phrase("mauvaise phrase", &h));
    }

    #[test]
    fn malformed_is_false() {
        assert!(!verify_phrase("x", "nimporte-quoi"));
        assert!(!verify_phrase("x", "pbkdf2:abc:00:00"));
        assert!(!verify_phrase("x", "md5:1:00:00"));
    }

    #[test]
    fn known_vector_matches_python_format() {
        // Sel et itérations fixés : le format doit rester `pbkdf2:iter:sel:hash`.
        let h = hash_phrase_with_salt("test", &[0u8; 16], 1);
        assert!(h.starts_with("pbkdf2:1:00000000000000000000000000000000:"));
        assert!(verify_phrase("test", &h));
    }
}
