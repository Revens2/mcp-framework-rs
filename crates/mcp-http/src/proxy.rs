//! Primitives de relais transparent vers un upstream MCP.
//!
//! Miroir exact des passerelles Python (`upstream.py`) :
//! * en-têtes requête retransmis : `content-type`, `accept`, `mcp-session-id`,
//!   `mcp-protocol-version` (avec réécriture 2026-07-28 → 2025-11-25),
//!   `last-event-id`, `user-agent`. Ni `host`, ni `origin` (l'upstream
//!   répondrait 403), ni `accept-encoding` (pas de compression intermédiaire) ;
//! * en-têtes réponse : `content-type`, `mcp-session-id`, `cache-control` ;
//! * filtrage `tools/list` sur JSON nu et enveloppe SSE ;
//! * les sessions MCP restent la propriété de l'upstream (`mcp-session-id`
//!   transmis sans modification dans les deux sens).

use http::{HeaderMap, HeaderName};
use serde_json::Value;

use mcp_core::protocol::normalize_upstream_version;

/// En-têtes de requête retransmis à l'upstream.
pub const FORWARD_REQUEST_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    "mcp-session-id",
    "mcp-protocol-version",
    "last-event-id",
    "user-agent",
];

/// En-têtes de réponse retransmis au client.
pub const FORWARD_RESPONSE_HEADERS: &[&str] = &["content-type", "mcp-session-id", "cache-control"];

/// Filtre les en-têtes de requête vers l'upstream (+ réécriture de version).
pub fn forward_request_headers(incoming: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for name in FORWARD_REQUEST_HEADERS {
        let Ok(header_name) = HeaderName::try_from(*name) else {
            continue;
        };
        let Some(value) = incoming.get(&header_name) else {
            continue;
        };
        if *name == "mcp-protocol-version" {
            if let Ok(v) = value.to_str() {
                let rewritten = normalize_upstream_version(v.trim());
                if let Ok(hv) = rewritten.parse() {
                    out.insert(header_name, hv);
                }
                continue;
            }
        }
        out.insert(header_name, value.clone());
    }
    out
}

/// Filtre les en-têtes de réponse vers le client.
pub fn forward_response_headers(incoming: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for name in FORWARD_RESPONSE_HEADERS {
        let Ok(header_name) = HeaderName::try_from(*name) else {
            continue;
        };
        if let Some(value) = incoming.get(&header_name) {
            out.insert(header_name, value.clone());
        }
    }
    out
}

/// Ne garde que les outils `visibles` dans une réponse `tools/list` JSON.
/// Corps non-JSON ou sans `result.tools` : retourné tel quel (jamais d'échec).
pub fn filter_tools_json(body: &[u8], visible: &std::collections::HashSet<String>) -> Vec<u8> {
    let mut data: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return body.to_vec(),
    };
    let Some(tools) = data
        .get_mut("result")
        .and_then(|r| r.get_mut("tools"))
        .and_then(|t| t.as_array_mut())
    else {
        return body.to_vec();
    };
    let before = tools.len();
    tools.retain(|t| {
        t.get("name")
            .and_then(|n| n.as_str())
            .is_some_and(|n| visible.contains(n))
    });
    if tools.len() == before {
        return body.to_vec();
    }
    serde_json::to_vec(&data).unwrap_or_else(|_| body.to_vec())
}

/// Ne garde que les outils `visibles` dans une enveloppe SSE (`data:` par ligne).
pub fn filter_tools_sse(body: &[u8], visible: &std::collections::HashSet<String>) -> Vec<u8> {
    let mut changed = false;
    let mut out_lines: Vec<Vec<u8>> = Vec::new();
    for line in body.split(|b| *b == b'\n') {
        if let Some(payload) = line.strip_prefix(b"data: ") {
            if let Ok(mut data) = serde_json::from_slice::<Value>(payload) {
                if let Some(tools) = data
                    .get_mut("result")
                    .and_then(|r| r.get_mut("tools"))
                    .and_then(|t| t.as_array_mut())
                {
                    let before = tools.len();
                    tools.retain(|t| {
                        t.get("name")
                            .and_then(|n| n.as_str())
                            .is_some_and(|n| visible.contains(n))
                    });
                    if tools.len() != before {
                        let mut newline = b"data: ".to_vec();
                        newline.extend_from_slice(
                            &serde_json::to_vec(&data).unwrap_or_else(|_| payload.to_vec()),
                        );
                        out_lines.push(newline);
                        changed = true;
                        continue;
                    }
                }
            }
        }
        out_lines.push(line.to_vec());
    }
    if changed {
        out_lines.join(&b'\n')
    } else {
        body.to_vec()
    }
}

/// Filtre une réponse `tools/list` selon son content-type (JSON nu ou SSE).
pub fn filter_tools_list(
    body: &[u8],
    content_type: &str,
    visible: &std::collections::HashSet<String>,
) -> Vec<u8> {
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("text/event-stream") {
        filter_tools_sse(body, visible)
    } else if ct.contains("application/json") {
        filter_tools_json(body, visible)
    } else {
        body.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn visible() -> HashSet<String> {
        ["list-events".to_string(), "ping".to_string()]
            .into_iter()
            .collect()
    }

    #[test]
    fn rewrites_protocol_version_only() {
        let mut incoming = HeaderMap::new();
        incoming.insert("mcp-protocol-version", "2026-07-28".parse().unwrap());
        incoming.insert("origin", "https://evil.example".parse().unwrap());
        incoming.insert("host", "x".parse().unwrap());
        let out = forward_request_headers(&incoming);
        assert_eq!(out["mcp-protocol-version"], "2025-11-25");
        assert!(!out.contains_key("origin"));
        assert!(!out.contains_key("host"));
    }

    #[test]
    fn json_filter_keeps_shape() {
        let body = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list-events"},{"name":"manage-accounts"}]}}"#;
        let out = filter_tools_json(body, &visible());
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(v["result"]["tools"][0]["name"], "list-events");
    }

    #[test]
    fn sse_filter_keeps_other_lines() {
        let body = b": ping\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"ping\"},{\"name\":\"manage-accounts\"}]}}\n\n";
        let out = filter_tools_sse(body, &visible());
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with(": ping"));
        assert!(text.contains("\"ping\""));
        assert!(!text.contains("manage-accounts"));
    }

    #[test]
    fn unknown_content_type_passes_through() {
        let body = b"hello";
        assert_eq!(filter_tools_list(body, "text/plain", &visible()), b"hello");
    }
}
