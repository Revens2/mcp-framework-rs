//! Testkit contractuel : comparer ancien vs nouveau serveur.
//!
//! Utilisé en phase 2 (canary) : mêmes requêtes `initialize` / `tools/list` /
//! `tools/call` / `resources` / `prompts` contre les deux serveurs, puis
//! [`compare_tools_list`] et [`compare_json`] relèvent toute divergence.
//! Zéro divergence non expliquée avant bascule.

use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// Normalise une réponse `tools/list` : outils triés par nom.
pub fn normalize_tools_list(body: &Value) -> Vec<Value> {
    let mut tools: Vec<Value> = body
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .cloned()
        .unwrap_or_default();
    tools.sort_by(|a, b| {
        a.get("name")
            .and_then(|n| n.as_str())
            .cmp(&b.get("name").and_then(|n| n.as_str()))
    });
    tools
}

/// Compare deux `tools/list` (noms + schemas). Retourne les divergences
/// (vide = contrat identique).
pub fn compare_tools_list(old: &Value, new: &Value) -> Vec<String> {
    let mut diffs = Vec::new();
    let old_map: HashMap<String, Value> = normalize_tools_list(old)
        .into_iter()
        .filter_map(|t| {
            let name = t.get("name")?.as_str()?.to_string();
            Some((name, t))
        })
        .collect();
    let new_map: HashMap<String, Value> = normalize_tools_list(new)
        .into_iter()
        .filter_map(|t| {
            let name = t.get("name")?.as_str()?.to_string();
            Some((name, t))
        })
        .collect();
    let old_names: HashSet<&String> = old_map.keys().collect();
    let new_names: HashSet<&String> = new_map.keys().collect();
    for missing in old_names.difference(&new_names) {
        diffs.push(format!("outil perdu : {missing}"));
    }
    for added in new_names.difference(&old_names) {
        diffs.push(format!("outil ajoute : {added}"));
    }
    for name in old_names.intersection(&new_names) {
        let o = &old_map[*name];
        let n = &new_map[*name];
        if o.get("description") != n.get("description") {
            diffs.push(format!("description modifiee : {name}"));
        }
        if o.get("inputSchema") != n.get("inputSchema") {
            diffs.push(format!("schema modifie : {name}"));
        }
    }
    diffs.sort();
    diffs
}

/// Compare deux documents JSON (capabilities, resources, prompts…).
/// Retourne une description textuelle, ou `None` si identiques.
pub fn compare_json(old: &Value, new: &Value) -> Option<String> {
    if old == new {
        return None;
    }
    Some(format!("divergence : {old} != {new}"))
}

/// Client JSON-RPC minimal pour les comparaisons live (headers Bearer fournis
/// par l'appelant — jamais journalisés, voir `mcp-observe::redact`).
pub async fn post_jsonrpc(
    client: &reqwest::Client,
    url: &str,
    headers: &[(&str, &str)],
    body: &Value,
) -> Result<Value, String> {
    let mut req = client.post(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = req.json(body).send().await.map_err(|e| {
        if e.is_timeout() {
            "http: timeout".to_string()
        } else if e.is_connect() {
            "http: connect".to_string()
        } else {
            "http: erreur".to_string()
        }
    })?;
    res.json::<Value>().await.map_err(|e| format!("json: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn identical_lists_have_no_diff() {
        let a = json!({"result": {"tools": [
            {"name": "b", "inputSchema": {"type": "object"}},
            {"name": "a", "inputSchema": {"type": "object"}},
        ]}});
        // Ordre différent, même contrat.
        let b = json!({"result": {"tools": [
            {"name": "a", "inputSchema": {"type": "object"}},
            {"name": "b", "inputSchema": {"type": "object"}},
        ]}});
        assert!(compare_tools_list(&a, &b).is_empty());
    }

    #[test]
    fn detects_loss_and_schema_change() {
        let old = json!({"result": {"tools": [
            {"name": "a", "description": "x", "inputSchema": {"type": "object"}},
            {"name": "gone"},
        ]}});
        let new = json!({"result": {"tools": [
            {"name": "a", "description": "x", "inputSchema": {"type": "string"}},
            {"name": "fresh"},
        ]}});
        let diffs = compare_tools_list(&old, &new);
        assert!(diffs.iter().any(|d| d.contains("outil perdu : gone")));
        assert!(diffs.iter().any(|d| d.contains("outil ajoute : fresh")));
        assert!(diffs.iter().any(|d| d.contains("schema modifie : a")));
    }
}
