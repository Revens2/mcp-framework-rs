//! Serveur d'autorisation OAuth pour passerelles MCP.
//!
//! Miroir du montage Python (`oauth.py` + `consentement.py` + routes du SDK
//! `mcp.server.auth`) avec les mêmes contrats :
//! * métadonnées RFC 8414 (serveur d'autorisation) et RFC 9728 (ressource protégée) ;
//! * enregistrement dynamique de client (portées validées contre la liste connue) ;
//! * `authorize` → redirection vers la page de consentement locale (jamais
//!   d'auto-approbation) ; la page vérifie la phrase PBKDF2 puis émet un code ;
//! * codes à usage unique (90 s), accès opaque (3600 s), rafraîchissement avec
//!   rotation (30 j), demandes de consentement (600 s) ;
//! * `token` (code PKCE-S256 / refresh), `revoke` (toujours 200) ;
//! * jetons opaques `base64url(32 o)` (équivalent `secrets.token_urlsafe`) ;
//! * purge des expirés à chaque écriture (comme `MagasinOAuth._purger`).

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Json, Router,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::bearer::AccessTokenResolver;
use crate::consent::verify_phrase;

/// Durées (secondes) — identiques aux passerelles Python.
pub const CODE_TTL_S: u64 = 90;
pub const ACCESS_TTL_S: u64 = 3600;
pub const REFRESH_TTL_S: u64 = 30 * 24 * 3600;
pub const REQUEST_TTL_S: u64 = 600;

/// Configuration du serveur d'autorisation (une instance par service MCP).
#[derive(Debug, Clone)]
pub struct OAuthConfig {
    /// Issuer HTTPS public (ex. `https://mymcps.example/oauth/calendar`).
    pub issuer: String,
    /// URL de la ressource protégée (ex. `https://mymcps.example/calendar/mcp`).
    pub resource_url: String,
    /// Nom lisible de la ressource (metadata RFC 9728).
    pub resource_name: String,
    /// Portée par défaut (ex. `calendar:lecture`).
    pub default_scope: String,
    /// Portées valides du service (enregistrement + émission).
    pub valid_scopes: Vec<String>,
    /// Portées toujours soumises au consentement en plus des demandées
    /// (ex. calendar ajoute l'écriture pour approbation explicite).
    pub extra_submit_scopes: Vec<String>,
    /// Empreinte PBKDF2 de la phrase de consentement (`pbkdf2:iter:sel:hash`).
    pub consent_hash: String,
    /// Préfixe des client_id CLI statiques (info seulement, ex. `calendar-mcp-cli-statique`).
    pub static_client_id: String,
}

/// Client enregistré dynamiquement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    pub redirect_uris: Vec<String>,
    pub scope: String,
}

/// Demande de consentement en attente (page `/consentement`).
#[derive(Debug, Clone)]
pub struct PendingRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
pub struct CodeEntry {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: Option<String>,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
pub struct TokenEntry {
    pub client_id: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<u64>,
}

/// Magasin en mémoire (remplace `MagasinOAuth` fichier ; un backend persistant
/// peut implémenter le même comportement — voir `mcp-gateway::FileStore`… non :
/// la persistance fichier vit dans chaque dépôt via ce même magasin sérialisé).
#[derive(Debug, Default)]
pub struct MemoryStore {
    clients: Mutex<HashMap<String, OAuthClient>>,
    requests: Mutex<HashMap<String, PendingRequest>>,
    codes: Mutex<HashMap<String, CodeEntry>>,
    access: Mutex<HashMap<String, TokenEntry>>,
    refresh: Mutex<HashMap<String, TokenEntry>>,
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

/// Jeton opaque `base64url(32 octets)` sans padding (≃ `secrets.token_urlsafe(32)`).
pub fn new_opaque_token() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    base64url_nopad(&buf)
}

fn base64url_nopad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        // Aligne à gauche sur 24 bits (octets manquants = zéros à droite).
        let mut n = chunk.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b));
        n <<= 8 * (3 - chunk.len());
        let pad = 3 - chunk.len();
        let mut tmp = [0u8; 4];
        for (i, t) in tmp.iter_mut().enumerate() {
            *t = ALPHABET[((n >> (18 - 6 * i)) & 63) as usize];
        }
        for t in tmp.iter().take(4 - pad) {
            out.push(*t as char);
        }
    }
    out
}

impl MemoryStore {
    async fn purge(&self) {
        let now = now_s();
        self.requests.lock().await.retain(|_, r| r.expires_at > now);
        self.codes.lock().await.retain(|_, c| c.expires_at > now);
        self.access
            .lock()
            .await
            .retain(|_, t| t.expires_at.is_none_or(|e| e > now));
        self.refresh
            .lock()
            .await
            .retain(|_, t| t.expires_at.is_none_or(|e| e > now));
    }

    pub async fn register_client(&self, client: OAuthClient) {
        self.clients
            .lock()
            .await
            .insert(client.client_id.clone(), client);
    }

    pub async fn get_client(&self, client_id: &str) -> Option<OAuthClient> {
        self.clients.lock().await.get(client_id).cloned()
    }

    /// Dépose une demande de consentement, retourne son identifiant.
    pub async fn put_request(&self, req: PendingRequest) -> String {
        self.purge().await;
        let id = new_opaque_token();
        self.requests.lock().await.insert(id.clone(), req);
        id
    }

    /// Retire et retourne une demande (usage unique).
    pub async fn take_request(&self, id: &str) -> Option<PendingRequest> {
        let mut guard = self.requests.lock().await;
        let req = guard.remove(id)?;
        if req.expires_at <= now_s() {
            return None;
        }
        Some(req)
    }

    /// Émet un code à usage unique (90 s).
    pub async fn put_code(&self, entry: CodeEntry) -> String {
        self.purge().await;
        let code = new_opaque_token();
        self.codes.lock().await.insert(code.clone(), entry);
        code
    }

    /// Échange un code (usage unique, client vérifié par l'appelant).
    pub async fn take_code(&self, code: &str) -> Option<CodeEntry> {
        let mut guard = self.codes.lock().await;
        let entry = guard.remove(code)?;
        if entry.expires_at <= now_s() {
            return None;
        }
        Some(entry)
    }

    /// Émet un couple accès (3600 s) / rafraîchissement (30 j).
    pub async fn put_tokens(&self, client_id: &str, scopes: &[String]) -> (String, String) {
        self.purge().await;
        let access = new_opaque_token();
        let refresh = new_opaque_token();
        let now = now_s();
        self.access.lock().await.insert(
            access.clone(),
            TokenEntry {
                client_id: client_id.to_string(),
                scopes: scopes.to_vec(),
                expires_at: Some(now + ACCESS_TTL_S),
            },
        );
        self.refresh.lock().await.insert(
            refresh.clone(),
            TokenEntry {
                client_id: client_id.to_string(),
                scopes: scopes.to_vec(),
                expires_at: Some(now + REFRESH_TTL_S),
            },
        );
        (access, refresh)
    }

    pub async fn get_access(&self, token: &str) -> Option<TokenEntry> {
        let guard = self.access.lock().await;
        let entry = guard.get(token)?.clone();
        if entry.expires_at.is_none_or(|e| e > now_s()) {
            Some(entry)
        } else {
            None
        }
    }

    pub async fn get_refresh(&self, token: &str) -> Option<TokenEntry> {
        let guard = self.refresh.lock().await;
        let entry = guard.get(token)?.clone();
        if entry.expires_at.is_none_or(|e| e > now_s()) {
            Some(entry)
        } else {
            None
        }
    }

    /// Révoque un jeton (accès ou rafraîchissement). Toujours silencieuse.
    pub async fn revoke(&self, token: &str) {
        self.access.lock().await.remove(token);
        self.refresh.lock().await.remove(token);
    }
}

#[async_trait::async_trait]
impl AccessTokenResolver for MemoryStore {
    async fn resolve(&self, token: &str) -> Option<(String, HashSet<String>)> {
        let entry = self.get_access(token).await?;
        Some((entry.client_id, entry.scopes.into_iter().collect()))
    }
}

/// État partagé des routes OAuth.
#[derive(Clone)]
pub struct OAuthState {
    pub config: Arc<OAuthConfig>,
    pub store: Arc<MemoryStore>,
}

// ---------------------------------------------------------------------------
// Métadonnées (découverte)
// ---------------------------------------------------------------------------

/// Document RFC 8414 (serveur d'autorisation).
///
/// Parité `activity-mcp/oauth.py::authorization_server` : méthodes
/// `["none", "client_secret_post", "client_secret_basic"]` (clients publics
/// PKCE + confidentiels). Les gateways Python historiques via SDK annoncent
/// parfois uniquement `["client_secret_post", "client_secret_basic"]`
/// (sans `none`) ; annoncer `none` en plus est permissif et requis par les
/// connecteurs PKCE publics — divergence documentée, fail-open exclu.
pub fn authorization_server_metadata(config: &OAuthConfig) -> serde_json::Value {
    let iss = config.issuer.trim_end_matches('/');
    serde_json::json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/authorize"),
        "token_endpoint": format!("{iss}/token"),
        "registration_endpoint": format!("{iss}/register"),
        "revocation_endpoint": format!("{iss}/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": config.valid_scopes,
    })
}

/// Document RFC 9728 (ressource protégée).
///
/// Parité Python (`protected_resource`) : inclut `bearer_methods_supported`
/// `["header"]` (seul mode supporté, jamais query) + `resource_name`.
pub fn protected_resource_metadata(config: &OAuthConfig) -> serde_json::Value {
    serde_json::json!({
        "resource": config.resource_url,
        "authorization_servers": [config.issuer.trim_end_matches('/')],
        "scopes_supported": config.valid_scopes,
        "bearer_methods_supported": ["header"],
        "resource_name": config.resource_name,
    })
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    client_id: String,
    redirect_uri: String,
    scope: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    resource: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RegisterBody {
    redirect_uris: Vec<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    client_name: Option<String>,
}

#[derive(Debug, Serialize)]
struct RegisterResponse {
    client_id: String,
    redirect_uris: Vec<String>,
    scope: String,
}

#[derive(Debug, Deserialize)]
struct TokenForm {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
}

#[derive(Debug, Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
    refresh_token: String,
    scope: String,
}

#[derive(Debug, Deserialize)]
struct RevokeForm {
    token: String,
}

#[derive(Debug, Deserialize)]
struct ConsentQuery {
    demande: String,
}

#[derive(Debug, Deserialize)]
struct ConsentForm {
    demande: String,
    phrase: String,
}

fn split_scopes(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("")
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

async fn well_known_auth_server(State(state): State<OAuthState>) -> Json<serde_json::Value> {
    Json(authorization_server_metadata(&state.config))
}

async fn well_known_protected_resource(State(state): State<OAuthState>) -> Json<serde_json::Value> {
    Json(protected_resource_metadata(&state.config))
}

async fn register(State(state): State<OAuthState>, Json(body): Json<RegisterBody>) -> Response {
    if body.redirect_uris.is_empty() {
        return (StatusCode::BAD_REQUEST, "redirect_uris requis").into_response();
    }
    // Portées inconnues refusées (fail-closed) ; défaut = portée de lecture.
    let wanted = split_scopes(body.scope.as_deref());
    let wanted = if wanted.is_empty() {
        vec![state.config.default_scope.clone()]
    } else {
        wanted
    };
    if wanted
        .iter()
        .any(|s| !state.config.valid_scopes.contains(s))
    {
        return (StatusCode::BAD_REQUEST, "portee inconnue").into_response();
    }
    let client = OAuthClient {
        client_id: format!("client-{}", &new_opaque_token()[..16]),
        redirect_uris: body.redirect_uris,
        scope: wanted.join(" "),
    };
    state.store.register_client(client.clone()).await;
    (
        StatusCode::CREATED,
        Json(RegisterResponse {
            client_id: client.client_id,
            redirect_uris: client.redirect_uris,
            scope: client.scope,
        }),
    )
        .into_response()
}

async fn authorize(State(state): State<OAuthState>, Query(q): Query<AuthorizeQuery>) -> Response {
    let Some(client) = state.store.get_client(&q.client_id).await else {
        return (StatusCode::BAD_REQUEST, "client inconnu").into_response();
    };
    if !client.redirect_uris.iter().any(|u| u == &q.redirect_uri) {
        return (StatusCode::BAD_REQUEST, "redirect_uri non enregistree").into_response();
    }
    // Jamais d'auto-approbation : renvoi vers la page de consentement.
    // Les connecteurs ne demandent que la portée d'enregistrement : on soumet
    // TOUJOURS lecture+écriture à l'approbation (jamais silencieux).
    let mut requested = split_scopes(q.scope.as_deref());
    if requested.is_empty() {
        requested.push(state.config.default_scope.clone());
    }
    for extra in &state.config.extra_submit_scopes {
        if !requested.contains(extra) {
            requested.push(extra.clone());
        }
    }
    let id = state
        .store
        .put_request(PendingRequest {
            client_id: client.client_id,
            redirect_uri: q.redirect_uri,
            state: q.state,
            code_challenge: q.code_challenge,
            scopes: requested,
            resource: q.resource,
            expires_at: now_s() + REQUEST_TTL_S,
        })
        .await;
    let target = format!(
        "{}/consentement?demande={id}",
        state.config.issuer.trim_end_matches('/')
    );
    Redirect::to(&target).into_response()
}

async fn consent_page(State(state): State<OAuthState>, Query(q): Query<ConsentQuery>) -> Response {
    let _ = state;
    // La demande est vérifiée au POST ; la page ne révèle rien d'autre.
    let html = format!(
        "<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\">\
         <title>Consentement MCP</title></head><body>\
         <h1>Autoriser l'acces ?</h1>\
         <form method=\"post\" action=\"consentement\">\
         <input type=\"hidden\" name=\"demande\" value=\"{}\">\
         <label>Phrase de passe : <input type=\"password\" name=\"phrase\" autocomplete=\"off\"></label>\
         <button type=\"submit\">Autoriser</button></form></body></html>",
        html_escape(&q.demande)
    );
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn consent_submit(
    State(state): State<OAuthState>,
    Form(form): Form<ConsentForm>,
) -> Response {
    if !verify_phrase(&form.phrase, &state.config.consent_hash) {
        return (StatusCode::FORBIDDEN, "Phrase de passe refusee.").into_response();
    }
    let Some(req) = state.store.take_request(&form.demande).await else {
        return (StatusCode::BAD_REQUEST, "Demande inconnue ou expiree.").into_response();
    };
    let code = state
        .store
        .put_code(CodeEntry {
            client_id: req.client_id,
            redirect_uri: req.redirect_uri.clone(),
            code_challenge: req.code_challenge,
            scopes: req.scopes,
            resource: req.resource,
            expires_at: now_s() + CODE_TTL_S,
        })
        .await;
    let sep = if req.redirect_uri.contains('?') {
        "&"
    } else {
        "?"
    };
    let mut target = format!("{}{}code={code}", req.redirect_uri, sep);
    if let Some(s) = req.state {
        target.push_str(&format!("&state={}", url_encode(&s)));
    }
    Redirect::to(&target).into_response()
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Vérifie PKCE-S256 : `BASE64URL(SHA256(verifier)) == challenge`.
pub fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(verifier.as_bytes());
    base64url_nopad(&digest) == challenge
}

async fn token(State(state): State<OAuthState>, Form(form): Form<TokenForm>) -> Response {
    match form.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(redirect_uri), Some(client_id)) =
                (form.code, form.redirect_uri, form.client_id)
            else {
                return (StatusCode::BAD_REQUEST, "parametres manquants").into_response();
            };
            // Usage unique : retiré AVANT émission (anti-rejeu).
            let Some(entry) = state.store.take_code(&code).await else {
                return (StatusCode::BAD_REQUEST, "code invalide").into_response();
            };
            if entry.client_id != client_id || entry.redirect_uri != redirect_uri {
                return (StatusCode::BAD_REQUEST, "code invalide").into_response();
            }
            // Liaison RFC 8707 : si le code porte une ressource, la requête
            // d'échange doit désigner la même.
            if entry.resource.is_some() && entry.resource != form.resource {
                return (StatusCode::BAD_REQUEST, "ressource incoherente").into_response();
            }
            if let Some(challenge) = entry.code_challenge {
                let Some(verifier) = form.code_verifier else {
                    return (StatusCode::BAD_REQUEST, "code_verifier requis").into_response();
                };
                if !verify_pkce_s256(&verifier, &challenge) {
                    return (StatusCode::BAD_REQUEST, "PKCE invalide").into_response();
                }
            }
            let (access, refresh) = state.store.put_tokens(&client_id, &entry.scopes).await;
            (
                StatusCode::OK,
                Json(TokenResponse {
                    access_token: access,
                    token_type: "Bearer".to_string(),
                    expires_in: ACCESS_TTL_S,
                    refresh_token: refresh,
                    scope: entry.scopes.join(" "),
                }),
            )
                .into_response()
        }
        "refresh_token" => {
            let (Some(refresh), Some(client_id)) = (form.refresh_token, form.client_id) else {
                return (StatusCode::BAD_REQUEST, "parametres manquants").into_response();
            };
            let Some(entry) = state.store.get_refresh(&refresh).await else {
                return (StatusCode::BAD_REQUEST, "refresh invalide").into_response();
            };
            if entry.client_id != client_id {
                return (StatusCode::BAD_REQUEST, "refresh invalide").into_response();
            }
            let scopes = split_scopes(form.scope.as_deref());
            let scopes = if scopes.is_empty() {
                entry.scopes.clone()
            } else {
                scopes
            };
            if scopes
                .iter()
                .any(|s| !state.config.valid_scopes.contains(s))
            {
                return (StatusCode::BAD_REQUEST, "portee inconnue").into_response();
            }
            // Rotation : l'ancien rafraîchissement est révoqué à l'échange.
            state.store.revoke(&refresh).await;
            let (access, refresh) = state.store.put_tokens(&client_id, &scopes).await;
            (
                StatusCode::OK,
                Json(TokenResponse {
                    access_token: access,
                    token_type: "Bearer".to_string(),
                    expires_in: ACCESS_TTL_S,
                    refresh_token: refresh,
                    scope: scopes.join(" "),
                }),
            )
                .into_response()
        }
        _ => (StatusCode::BAD_REQUEST, "grant_type non pris en charge").into_response(),
    }
}

async fn revoke(State(state): State<OAuthState>, Form(form): Form<RevokeForm>) -> Response {
    state.store.revoke(&form.token).await;
    StatusCode::OK.into_response()
}

/// Routes du serveur d'autorisation (à monter sous l'issuer, ex. `/oauth/calendar`).
pub fn auth_router(state: OAuthState) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(well_known_auth_server),
        )
        .route("/register", post(register))
        .route("/authorize", get(authorize))
        .route("/consentement", get(consent_page).post(consent_submit))
        .route("/token", post(token))
        .route("/revoke", post(revoke))
        .with_state(state)
}

/// Routes de ressource protégée RFC 9728 (à monter à la racine du service).
/// `alias_paths` : chemins supplémentaires servant le même document (nginx
/// forwarde le chemin public complet, ex.
/// `/.well-known/oauth-protected-resource/calendar/mcp`).
pub fn protected_resource_router(state: OAuthState, alias_paths: &[&str]) -> Router {
    let mut router = Router::new().route(
        "/.well-known/oauth-protected-resource",
        get(well_known_protected_resource),
    );
    for path in alias_paths {
        router = router.route(path, get(well_known_protected_resource));
    }
    router.with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    fn test_config() -> OAuthConfig {
        OAuthConfig {
            issuer: "https://mymcps.example/oauth/calendar".to_string(),
            resource_url: "https://mymcps.example/calendar/mcp".to_string(),
            resource_name: "Calendar MCP (passerelle)".to_string(),
            default_scope: "calendar:lecture".to_string(),
            valid_scopes: vec![
                "calendar:lecture".to_string(),
                "calendar:ecriture".to_string(),
            ],
            extra_submit_scopes: vec!["calendar:ecriture".to_string()],
            consent_hash: crate::consent::hash_phrase("phrase-test"),
            static_client_id: "calendar-mcp-cli-statique".to_string(),
        }
    }

    fn test_state() -> OAuthState {
        OAuthState {
            config: Arc::new(test_config()),
            store: Arc::new(MemoryStore::default()),
        }
    }

    #[test]
    fn metadata_shapes() {
        let cfg = test_config();
        let as_meta = authorization_server_metadata(&cfg);
        assert_eq!(as_meta["issuer"], "https://mymcps.example/oauth/calendar");
        assert!(as_meta["code_challenge_methods_supported"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("S256")));
        // Parité activity-mcp/oauth.py (v0.2.0).
        let methods = as_meta["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap();
        for m in ["none", "client_secret_post", "client_secret_basic"] {
            assert!(methods.contains(&serde_json::json!(m)), "{methods:?}");
        }
        let prm = protected_resource_metadata(&cfg);
        assert_eq!(prm["resource"], "https://mymcps.example/calendar/mcp");
        assert_eq!(
            prm["bearer_methods_supported"],
            serde_json::json!(["header"])
        );
        assert!(prm.get("resource_name").is_some());
    }

    #[test]
    fn metadata_parity_activity_vectors() {
        // Vecteurs contractuels issus de `activity-mcp/oauth.py` (ISSUER/RESOURCE).
        let cfg = OAuthConfig {
            issuer: "https://mymcps.example/oauth/activity".to_string(),
            resource_url: "https://mymcps.example/activity/mcp".to_string(),
            resource_name: "ActivityWatch lecture seule (tracker personnel)".to_string(),
            default_scope: "activity:read".to_string(),
            valid_scopes: vec!["activity:read".to_string()],
            extra_submit_scopes: vec![],
            consent_hash: crate::consent::hash_phrase("phrase-test"),
            static_client_id: "activity-mcp-cli-statique".to_string(),
        };
        let prm = protected_resource_metadata(&cfg);
        assert_eq!(prm["resource"], "https://mymcps.example/activity/mcp");
        assert_eq!(
            prm["authorization_servers"],
            serde_json::json!(["https://mymcps.example/oauth/activity"])
        );
        assert_eq!(
            prm["scopes_supported"],
            serde_json::json!(["activity:read"])
        );
        assert_eq!(
            prm["bearer_methods_supported"],
            serde_json::json!(["header"])
        );
        let as_meta = authorization_server_metadata(&cfg);
        assert_eq!(as_meta["issuer"], "https://mymcps.example/oauth/activity");
        assert_eq!(
            as_meta["authorization_endpoint"],
            "https://mymcps.example/oauth/activity/authorize"
        );
    }

    #[test]
    fn pkce_vector() {
        // RFC 7636 appendix B.
        assert!(verify_pkce_s256(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!verify_pkce_s256(
            "mauvais",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
    }

    #[tokio::test]
    async fn register_rejects_unknown_scope() {
        let app = auth_router(test_state());
        let res = app
            .oneshot(
                Request::post("/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"redirect_uris":["https://client.example/cb"],"scope":"admin:tout"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn full_code_flow_with_rotation() {
        let state = test_state();
        let app = auth_router(state.clone());
        // 1. register
        let res = app
            .oneshot(
                Request::post("/register")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"redirect_uris":["https://client.example/cb"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let reg: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let client_id = reg["client_id"].as_str().unwrap().to_string();

        // 2. authorize -> 303 vers consentement
        let app = auth_router(state.clone());
        let uri = format!(
            "/authorize?client_id={client_id}&redirect_uri=https://client.example/cb&scope=calendar:lecture&state=xyz"
        );
        let res = app
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let location = res.headers()["location"].to_str().unwrap().to_string();
        assert!(location.contains("/consentement?demande="));
        let demande = location.split("demande=").nth(1).unwrap();

        // 3. consentement (mauvaise phrase -> 403, bonne -> 303 vers client)
        let app = auth_router(state.clone());
        let res = app
            .oneshot(
                Request::post("/consentement")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("demande={demande}&phrase=mauvaise")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let app = auth_router(state.clone());
        let res = app
            .oneshot(
                Request::post("/consentement")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("demande={demande}&phrase=phrase-test")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let loc = res.headers()["location"].to_str().unwrap().to_string();
        assert!(loc.starts_with("https://client.example/cb?code="));
        let code = loc
            .split("code=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string();

        // 4. token (code rejoué ensuite -> 400)
        let app = auth_router(state.clone());
        let res = app
            .oneshot(
                Request::post("/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={code}&redirect_uri=https://client.example/cb&client_id={client_id}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let tok: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(tok["token_type"], "Bearer");
        assert_eq!(tok["expires_in"], 3600);
        // lecture+écriture soumises au consentement (contrat calendar).
        assert!(tok["scope"].as_str().unwrap().contains("calendar:ecriture"));
        let access = tok["access_token"].as_str().unwrap().to_string();
        let refresh = tok["refresh_token"].as_str().unwrap().to_string();

        // résolveur Bearer : le jeton d'accès est valide.
        let resolved = state.store.resolve(&access).await.unwrap();
        assert!(resolved.1.contains("calendar:lecture"));

        // 5. rejeu du code -> 400
        let app = auth_router(state.clone());
        let res = app
            .oneshot(
                Request::post("/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={code}&redirect_uri=https://client.example/cb&client_id={client_id}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // 6. refresh avec rotation (ancien refresh révoqué).
        let app = auth_router(state.clone());
        let res = app
            .oneshot(
                Request::post("/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&refresh_token={refresh}&client_id={client_id}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let app = auth_router(state.clone());
        let res = app
            .oneshot(
                Request::post("/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=refresh_token&refresh_token={refresh}&client_id={client_id}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // 7. revoke (toujours 200, même inconnu).
        let app = auth_router(state.clone());
        let res = app
            .oneshot(
                Request::post("/revoke")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("token={access}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(state.store.resolve(&access).await.is_none());
    }
}
