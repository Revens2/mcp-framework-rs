//! Politique d'outils fail-closed.
//!
//! Miroir de `politique.py` : chaque outil est classé (lecture / écriture /
//! bloqué / inconnu). Inconnu → refusé. `manage-accounts` et assimilés →
//! bloqués même avec la portée d'écriture. La source UNIQUE d'autorisation est
//! la portée du jeton déjà validé — jamais un en-tête client.
//!
//! Le métier de chaque MCP reste local à son dépôt : il fournit une
//! implémentation de [`ToolPolicy`] (ou [`FnPolicy`).

use std::collections::{HashMap, HashSet};

/// Classification d'un outil.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolClass {
    /// Lecture seule : portée de lecture suffit.
    Read,
    /// Écriture : portée d'écriture exigée.
    Write,
    /// Jamais autorisé (ex. administration de comptes), même en écriture.
    Blocked,
    /// Outil inconnu : refusé (fail-closed).
    Unknown,
}

/// Politique d'autorisation d'un MCP.
pub trait ToolPolicy: Send + Sync {
    /// Portée de lecture du service (ex. `calendar:lecture`).
    fn read_scope(&self) -> &str;
    /// Portée d'écriture du service (ex. `calendar:ecriture`).
    fn write_scope(&self) -> &str;
    /// Classification d'un outil.
    fn classify(&self, tool: &str) -> ToolClass;

    /// Outils annonçables pour ces portées (filtrage `tools/list`).
    fn visibles(&self, _scopes: &HashSet<String>) -> HashSet<String> {
        HashSet::new()
    }

    /// `None` = autorisé, `Some(raison)` = refusé avec ce motif.
    fn autoriser_call(&self, tool: &str, scopes: &HashSet<String>) -> Option<String> {
        match self.classify(tool) {
            ToolClass::Blocked => Some(format!("outil bloque par politique : {tool}")),
            ToolClass::Unknown => Some(format!("outil inconnu (fail-closed) : {tool}")),
            ToolClass::Read => {
                if scopes.contains(self.read_scope()) || scopes.contains(self.write_scope()) {
                    None
                } else {
                    Some(format!("portee {0} requise pour {tool}", self.read_scope()))
                }
            }
            ToolClass::Write => {
                if scopes.contains(self.write_scope()) {
                    None
                } else {
                    Some(format!(
                        "portee {0} requise pour {tool}",
                        self.write_scope()
                    ))
                }
            }
        }
    }
}

/// Politique déclarative : table outil → classe + portées du service.
#[derive(Debug, Clone)]
pub struct TablePolicy {
    read_scope: String,
    write_scope: String,
    classes: HashMap<String, ToolClass>,
    /// Outils de lecture annoncés même sans portée d'écriture : dérivés de la table.
    announce_all_known: bool,
}

impl TablePolicy {
    pub fn new(read_scope: &str, write_scope: &str, entries: &[(&str, ToolClass)]) -> Self {
        Self {
            read_scope: read_scope.to_string(),
            write_scope: write_scope.to_string(),
            classes: entries.iter().map(|(n, c)| (n.to_string(), *c)).collect(),
            announce_all_known: false,
        }
    }

    /// Annonce tous les outils connus non bloqués (au lieu du minimum par portée).
    pub fn announce_all_known(mut self) -> Self {
        self.announce_all_known = true;
        self
    }
}

impl ToolPolicy for TablePolicy {
    fn read_scope(&self) -> &str {
        &self.read_scope
    }
    fn write_scope(&self) -> &str {
        &self.write_scope
    }
    fn classify(&self, tool: &str) -> ToolClass {
        self.classes
            .get(tool)
            .copied()
            .unwrap_or(ToolClass::Unknown)
    }
    fn visibles(&self, scopes: &HashSet<String>) -> HashSet<String> {
        let can_write = scopes.contains(&self.write_scope);
        let can_read = can_write || scopes.contains(&self.read_scope);
        self.classes
            .iter()
            .filter(|(_, c)| match c {
                ToolClass::Blocked => false,
                ToolClass::Unknown => false,
                ToolClass::Write => can_write || self.announce_all_known,
                ToolClass::Read => can_read || self.announce_all_known,
            })
            .map(|(n, _)| n.clone())
            .collect()
    }
}

/// Résultat de l'analyse d'un corps JSON-RPC (sans l'exécuter).
#[derive(Debug, PartialEq, Eq)]
pub enum CallDecision {
    /// Pas un `tools/call` (initialize, ping, notifications, tools/list…) : relais verbatim.
    Passthrough,
    /// `tools/call` autorisé à ce stade (le contrôle fin suit via [`ToolPolicy`]).
    Call {
        id: Option<serde_json::Value>,
        name: String,
    },
    /// Corps illisible → erreur `-32700`.
    ParseError,
    /// Lot JSON-RPC → erreur `-32600` (non pris en charge, fail-closed).
    BatchRejected,
    /// `tools/call` sans nom → refus local.
    Nameless { id: Option<serde_json::Value> },
}

/// Analyse fail-closed d'un corps de requête (miroir `ProxyMCP._decider`).
pub fn decide_body(body: &[u8]) -> CallDecision {
    let data: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return CallDecision::ParseError,
    };
    if data.is_array() {
        return CallDecision::BatchRejected;
    }
    let Some(method) = data.get("method").and_then(|m| m.as_str()) else {
        return CallDecision::Passthrough;
    };
    if method != "tools/call" {
        return CallDecision::Passthrough;
    }
    let id = data.get("id").cloned();
    match data
        .get("params")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
    {
        Some(name) if !name.is_empty() => CallDecision::Call {
            id,
            name: name.to_string(),
        },
        _ => CallDecision::Nameless { id },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> TablePolicy {
        TablePolicy::new(
            "calendar:lecture",
            "calendar:ecriture",
            &[
                ("list-events", ToolClass::Read),
                ("create-event", ToolClass::Write),
                ("manage-accounts", ToolClass::Blocked),
            ],
        )
    }

    fn scopes(s: &[&str]) -> HashSet<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn blocked_even_with_write() {
        let p = policy();
        assert!(p
            .autoriser_call("manage-accounts", &scopes(&["calendar:ecriture"]))
            .is_some());
    }

    #[test]
    fn unknown_is_closed() {
        let p = policy();
        assert!(p
            .autoriser_call("outil-nouveau", &scopes(&["calendar:ecriture"]))
            .is_some());
    }

    #[test]
    fn read_allowed_with_either_scope() {
        let p = policy();
        assert!(p
            .autoriser_call("list-events", &scopes(&["calendar:lecture"]))
            .is_none());
        assert!(p
            .autoriser_call("list-events", &scopes(&["calendar:ecriture"]))
            .is_none());
        assert!(p.autoriser_call("list-events", &scopes(&[])).is_some());
    }

    #[test]
    fn write_needs_write_scope() {
        let p = policy();
        assert!(p
            .autoriser_call("create-event", &scopes(&["calendar:lecture"]))
            .is_some());
        assert!(p
            .autoriser_call("create-event", &scopes(&["calendar:ecriture"]))
            .is_none());
    }

    #[test]
    fn visibles_filters_by_scope() {
        let p = policy();
        let v = p.visibles(&scopes(&["calendar:lecture"]));
        assert!(v.contains("list-events"));
        assert!(!v.contains("create-event"));
        assert!(!v.contains("manage-accounts"));
    }

    #[test]
    fn decide_body_matrix() {
        assert_eq!(decide_body(b"pas du json"), CallDecision::ParseError);
        assert_eq!(decide_body(b"[1,2]"), CallDecision::BatchRejected);
        assert_eq!(
            decide_body(br#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#),
            CallDecision::Passthrough
        );
        assert_eq!(
            decide_body(br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"x"}}"#),
            CallDecision::Call {
                id: Some(serde_json::json!(2)),
                name: "x".to_string()
            }
        );
        assert!(matches!(
            decide_body(br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}"#),
            CallDecision::Nameless { .. }
        ));
    }
}
