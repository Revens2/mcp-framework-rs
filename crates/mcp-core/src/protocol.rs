//! Compatibilité des révisions MCP (dual-ère 2025-11-25 / 2026-07-28).
//!
//! Les passerelles Python réécrivent `mcp-protocol-version: 2026-07-28` vers
//! `2025-11-25` avant relais upstream (upstreams figés sur l'ère 2025).
//! Ce module expose la même règle + les listes de versions à annoncer côté
//! `ServerHandler::supported_protocol_versions` (rmcp ≥ 3.2 conserve les
//! révisions legacy sur `initialize`, 3.3 négocie via `negotiate_initialize`).

use std::borrow::Cow;

use rmcp::model::{InitializeResult, ProtocolVersion, ServerCapabilities};

/// Ère legacy : ce que les upstreams conteneurisés comprennent.
pub const LEGACY_VERSION: &str = "2025-11-25";
/// Ère courante : ce que les clients récents annoncent.
pub const CURRENT_VERSION: &str = "2026-07-28";

/// Réécriture appliquée par les passerelles avant relais upstream.
/// Retourne la version à transmettre (empruntée ou statique).
pub fn normalize_upstream_version(client_version: &str) -> &str {
    if client_version.trim() == CURRENT_VERSION {
        LEGACY_VERSION
    } else {
        client_version
    }
}

/// Versions annoncées par un serveur natif dual-ère.
pub fn dual_era_versions() -> Cow<'static, [ProtocolVersion]> {
    Cow::Borrowed(ProtocolVersion::KNOWN_VERSIONS)
}

/// Versions annoncées par un serveur legacy-only (ère 2025 max).
pub fn legacy_versions() -> Cow<'static, [ProtocolVersion]> {
    Cow::Borrowed(ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25))
}

/// `ServerInfo` (InitializeResult) avec nom/version/instructions explicites.
pub fn server_info(
    name: &str,
    version: &str,
    instructions: Option<String>,
    capabilities: ServerCapabilities,
) -> InitializeResult {
    let mut info = InitializeResult::new(capabilities);
    // `Implementation` est non-exhaustive : mutation plutôt que construction.
    info.server_info.name = name.to_string();
    info.server_info.version = version.to_string();
    info.instructions = instructions;
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_current_to_legacy_only() {
        assert_eq!(normalize_upstream_version("2026-07-28"), "2025-11-25");
        assert_eq!(normalize_upstream_version("2025-11-25"), "2025-11-25");
        assert_eq!(normalize_upstream_version("2025-06-18"), "2025-06-18");
    }

    #[test]
    fn legacy_list_excludes_current() {
        let v = legacy_versions();
        assert!(v.iter().any(|p| p.to_string() == "2025-11-25"));
        assert!(!v.iter().any(|p| p.to_string() == "2026-07-28"));
    }
}
