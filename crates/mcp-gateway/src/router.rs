//! Assemblage d'une passerelle complète.
//!
//! Composition calquée sur `app.construire_application` (Python) :
//! santé + métadonnées RFC 8414/9728 + routes OAuth + page de consentement +
//! `/mcp` (Bearer requis puis politique puis proxy) + 404 fourre-tout.

use std::sync::Arc;

use axum::{middleware, routing::get, Router};

use mcp_auth::{
    bearer::{bearer_middleware, BearerState, StaticBearer},
    filestore::{ChainedResolver, FileStore},
    jwt::{JwtConfig, JwtVerifier},
    oauth::{auth_router, protected_resource_router, MemoryStore, OAuthConfig, OAuthState},
    policy::ToolPolicy,
};
use mcp_http::{hardening, health};

use crate::proxy::{mcp_handler, McpState, ProxyMcp};

/// RFC 9728 well-known URL for a protected resource.
///
/// For resource `https://host/browser/mcp`, discovery lives at
/// `https://host/.well-known/oauth-protected-resource/browser/mcp`.
/// The issuer path must never be used here.
fn resource_metadata_url(resource_url: &str) -> Result<String, mcp_core::error::Error> {
    let parsed = url::Url::parse(resource_url).map_err(|e| {
        mcp_core::error::Error::Config(format!("resource_url invalide: {e}"))
    })?;
    if parsed.scheme() != "https" || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(mcp_core::error::Error::Config(
            "resource_url doit etre HTTPS, sans query ni fragment".to_string(),
        ));
    }
    let origin = parsed.origin().ascii_serialization();
    let path = parsed.path().trim_matches('/');
    if path.is_empty() {
        Ok(format!("{origin}/.well-known/oauth-protected-resource"))
    } else {
        Ok(format!(
            "{origin}/.well-known/oauth-protected-resource/{path}"
        ))
    }
}

/// Paramètres d'assemblage (le métier — politique, portées — reste au dépôt appelant).
pub struct GatewaySpec {
    pub service: String,
    pub required_scopes: Vec<String>,
    pub policy: Arc<dyn ToolPolicy>,
    pub oauth: OAuthConfig,
    pub static_token: String,
    pub static_token_scopes: Vec<String>,
    pub static_client_id: String,
    pub upstream: String,
    pub max_body_bytes: usize,
    /// Chemins PRM supplémentaires (passerelle derrière nginx à chemins publics).
    pub prm_alias_paths: Vec<String>,
}

/// Construit le routeur complet de la passerelle (sans JWT, comportement v0.1).
pub fn build_gateway(spec: GatewaySpec) -> Result<Router, mcp_core::error::Error> {
    build_gateway_full(spec, None, None)
}

/// Construit le routeur avec JWT HS256 optionnel (coexistence).
/// `jwt` = `None` ou désactivé → strictement identique à [`build_gateway`].
/// Erreur fail-closed si JWT activé avec secret trop court.
pub fn build_gateway_with_jwt(
    spec: GatewaySpec,
    jwt: Option<JwtConfig>,
) -> Result<Router, mcp_core::error::Error> {
    build_gateway_full(spec, jwt, None)
}

/// Construit le routeur avec JWT optionnel + pont fichier optionnel
/// (sessions OAuth Python existantes acceptées sans re-consentement).
/// `mount` = `None` (ou `etat_path` vide) → strictement identique à
/// [`build_gateway_with_jwt`].
pub fn build_gateway_with_jwt_and_filestore(
    spec: GatewaySpec,
    jwt: Option<JwtConfig>,
    mount: Option<FileStoreMount>,
) -> Result<Router, mcp_core::error::Error> {
    build_gateway_full(spec, jwt, mount)
}

/// Montage optionnel du pont fichier (transition : Python = authorization
/// server / control-plane et source de vérité des magasins, Rust = data-plane).
/// `etat_path` vide ou absent = pont désactivé (comportement v0.2 inchangé).
#[derive(Debug, Clone, Default)]
pub struct FileStoreMount {
    /// Chemin absolu de `etat.json` (ex. `/opt/calendar-mcp/oauth/etat.json`).
    pub etat_path: String,
    /// `Some(url)` = exige `resource` égale (parité vault) ;
    /// `None` = aucun contrôle `resource` (parité des 5 passerelles).
    pub expected_resource: Option<String>,
}

fn build_gateway_full(
    spec: GatewaySpec,
    jwt: Option<JwtConfig>,
    mount: Option<FileStoreMount>,
) -> Result<Router, mcp_core::error::Error> {
    let store = Arc::new(MemoryStore::default());
    let file = mount.filter(|m| !m.etat_path.trim().is_empty()).map(|m| {
        let fs = FileStore::new(&m.etat_path);
        let fs = match m.expected_resource {
            Some(r) if !r.trim().is_empty() => fs.with_expected_resource(r),
            _ => fs,
        };
        Arc::new(fs)
    });
    if let Some(f) = &file {
        // Fichier absent au boot = pont quand même monté, fail-closed par
        // requête (le magasin naît à la première émission Python) ; une erreur
        // réelle d'accès est journalisée sans empêcher le Bearer statique.
        if std::fs::metadata(f.etat_path()).is_ok() {
            tracing::info!("pont fichier OAuth (read-only) monte");
        } else {
            tracing::warn!("pont fichier OAuth illisible au boot (fail-closed par requete)");
        }
    }
    let chained = Arc::new(ChainedResolver::new(Arc::clone(&store), file));
    let oauth_state = OAuthState {
        config: Arc::new(spec.oauth.clone()),
        store,
    };
    let resource_metadata_url = resource_metadata_url(&spec.oauth.resource_url)?;
    let verifier = match jwt {
        None => None,
        Some(cfg) => Some(
            JwtVerifier::new(&cfg)
                .map_err(|e| mcp_core::error::Error::Config(format!("JWT invalide : {e}")))?,
        ),
    };
    let bearer_state = BearerState::with_jwt(
        StaticBearer::new(
            &spec.static_token,
            &spec.static_client_id,
            &spec.static_token_scopes,
        ),
        chained,
        verifier,
        spec.required_scopes.clone(),
        resource_metadata_url,
    );

    let mcp_state = McpState {
        proxy: ProxyMcp::new(&spec.upstream)?,
        policy: spec.policy,
    };

    // `/mcp` : Bearer d'abord, puis politique + proxy.
    let mcp_route = Router::new()
        .route(
            "/mcp",
            get(mcp_handler)
                .post(mcp_handler)
                .delete(mcp_handler)
                .route_layer(middleware::from_fn_with_state(
                    bearer_state,
                    bearer_middleware::<ChainedResolver>,
                )),
        )
        .with_state(mcp_state);

    let app = Router::new()
        .merge(health::router(&spec.service, "/mcp"))
        .merge(auth_router(oauth_state.clone()))
        .merge(protected_resource_router(
            oauth_state,
            &spec
                .prm_alias_paths
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        ))
        .merge(mcp_route);

    Ok(hardening::harden(app, spec.max_body_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use mcp_auth::policy::{TablePolicy, ToolClass};
    use tower::ServiceExt;

    fn test_spec() -> GatewaySpec {
        GatewaySpec {
            service: "test-gateway".to_string(),
            required_scopes: vec!["t:lecture".to_string()],
            policy: Arc::new(TablePolicy::new(
                "t:lecture",
                "t:ecriture",
                &[("ping", ToolClass::Read)],
            )),
            oauth: OAuthConfig {
                issuer: "https://gw.example/oauth/t".to_string(),
                resource_url: "https://gw.example/t/mcp".to_string(),
                resource_name: "T".to_string(),
                default_scope: "t:lecture".to_string(),
                valid_scopes: vec!["t:lecture".to_string(), "t:ecriture".to_string()],
                extra_submit_scopes: vec![],
                consent_hash: "pbkdf2:1:00:00".to_string(),
                static_client_id: "t-cli".to_string(),
            },
            static_token: "x".repeat(32),
            static_token_scopes: vec!["t:lecture".to_string()],
            static_client_id: "t-cli".to_string(),
            upstream: "http://127.0.0.1:9".to_string(),
            max_body_bytes: 1024 * 1024,
            prm_alias_paths: vec!["/.well-known/oauth-protected-resource/t/mcp".to_string()],
        }
    }

    #[tokio::test]
    async fn mcp_requires_bearer() {
        let app = build_gateway(test_spec()).unwrap();
        let res = app
            .oneshot(Request::post("/mcp").body(Body::from("{}")).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let challenge = res
            .headers()
            .get("www-authenticate")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(challenge.contains(
            "resource_metadata=\"https://gw.example/.well-known/oauth-protected-resource/t/mcp\""
        ));
    }

    #[test]
    fn rfc9728_url_derives_from_resource_not_issuer() {
        assert_eq!(
            resource_metadata_url("https://mymcps.example/browser/mcp").unwrap(),
            "https://mymcps.example/.well-known/oauth-protected-resource/browser/mcp"
        );
        assert_eq!(
            resource_metadata_url("https://mymcps.example/").unwrap(),
            "https://mymcps.example/.well-known/oauth-protected-resource"
        );
        assert!(resource_metadata_url("http://mymcps.example/browser/mcp").is_err());
        assert!(resource_metadata_url("https://mymcps.example/browser/mcp?x=1").is_err());
    }

    #[tokio::test]
    async fn jwt_short_secret_is_fail_closed() {
        let r = build_gateway_with_jwt(
            test_spec(),
            Some(JwtConfig {
                secret: "trop-court".to_string(),
                issuer: "https://gw.example/oauth/t".to_string(),
                audience: "https://gw.example/t/mcp".to_string(),
            }),
        );
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn jwt_valid_token_passes_bearer() {
        // Secret 100 % synthétique.
        let secret = "synthetique-gateway-test-0123456789ab";
        let app = build_gateway_with_jwt(
            test_spec(),
            Some(JwtConfig {
                secret: secret.to_string(),
                issuer: "https://gw.example/oauth/t".to_string(),
                audience: "https://gw.example/t/mcp".to_string(),
            }),
        )
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let claims = serde_json::json!({
            "iss": "https://gw.example/oauth/t",
            "aud": "https://gw.example/t/mcp",
            "scope": "t:lecture",
            "iat": now, "exp": now + 3600,
        });
        let tok = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap();
        let res = app
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", format!("Bearer {tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"outil-x"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        // Politique : outil inconnu -> refus local -32000 (auth OK, pas 401/403).
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["code"], -32000);
    }

    #[tokio::test]
    async fn filestore_bridge_accepts_python_session_without_reconsent() {
        // `etat.json` synthétique au format exact `MagasinOAuth` (fixture, jamais prod).
        let dir = std::env::temp_dir().join(format!(
            "mcp-gw-filestore-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let etat = dir.join("etat.json");
        let tok = "synthetique-pont-fichier-012345678901";
        let doc = serde_json::json!({
            "demandes": {}, "codes": {},
            "acces": { tok: {
                "jeton": tok, "client_id": "client-synth",
                "scopes": ["t:lecture"], "resource": serde_json::Value::Null,
                "expire_a": 9_999_999_999i64 } },
            "rafraichissements": {},
        });
        std::fs::write(&etat, doc.to_string()).unwrap();
        let app = build_gateway_with_jwt_and_filestore(
            test_spec(),
            None,
            Some(FileStoreMount {
                etat_path: etat.to_string_lossy().to_string(),
                expected_resource: None,
            }),
        )
        .unwrap();
        // Jeton "Python existant" : auth OK → refus local -32000 (pas 401).
        let res = app
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", format!("Bearer {tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"outil-x"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["code"], -32000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn filestore_absent_is_fail_closed_but_static_still_works() {
        let app = build_gateway_with_jwt_and_filestore(
            test_spec(),
            None,
            Some(FileStoreMount {
                etat_path: "/chemin/inexistant/etat.json".to_string(),
                expected_resource: None,
            }),
        )
        .unwrap();
        // Opaque inconnu → 401 (fichier absent = fail-closed).
        let res = app
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer inconnu-synth-0123456789abcdef")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        // Bearer statique toujours accepté (pont absent ne casse rien).
        let app = build_gateway_with_jwt_and_filestore(
            test_spec(),
            None,
            Some(FileStoreMount {
                etat_path: "/chemin/inexistant/etat.json".to_string(),
                expected_resource: None,
            }),
        )
        .unwrap();
        let res = app
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", format!("Bearer {}", "x".repeat(32)))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"outil-x"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn unknown_path_is_404() {
        let app = build_gateway(test_spec()).unwrap();
        let res = app
            .oneshot(Request::get("/admin").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn policy_refuses_unknown_tool_locally() {
        // Upstream injoignable mais le refus local arrive AVANT tout envoi.
        let app = build_gateway(test_spec()).unwrap();
        let body = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"outil-x"}}"#;
        let res = app
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", format!("Bearer {}", "x".repeat(32)))
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["id"], 7);
        assert_eq!(v["error"]["code"], -32000);
    }
}