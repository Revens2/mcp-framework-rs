//! Pont READ-ONLY vers le magasin OAuth fichier des passerelles Python.
//!
//! Contexte (transition) : Python reste authorization server / control-plane
//! et source de vérité des magasins (`MagasinOAuth` : `etat.json`, verrou
//! `flock` sur `<etat>.lock`, écriture atomique tmp+rename, `chmod 600`) ;
//! Rust sert le data-plane MCP. Ce résolveur permet aux sessions OAuth
//! existantes (jetons opaques) de survivre au cutover sans re-consentement.
//!
//! Format lu (commun aux 6 services opaques — calendar, tasks, vault, github,
//! orch, astra — seules les portées/chemins/noms clients diffèrent) :
//! ```json
//! {"demandes": {}, "codes": {},
//!  "acces": {"<jeton>": {"jeton": "..", "client_id": "..",
//!                        "scopes": ["x:lecture"], "resource": "..|null",
//!                        "expire_a": 1234567890}},
//!  "rafraichissements": {}}
//! ```
//!
//! Sémantique reproduite (`oauth.py::lire_acces` + middleware SDK
//! `bearer_auth.py::BearerAuthBackend.authenticate`, constatée sur le VPS) :
//! * existence dans `acces` + `expire_a` (epoch s) strictement futur —
//!   `expire_a` absent/zéro/non-entier = expiré = rejet ;
//! * portées retournées telles quelles (le middleware exige ensuite les
//!   portées requises, la politique d'outils affine — jamais d'en-tête client) ;
//! * `resource` : parité différenciée. Les 5 passerelles montent
//!   `BearerAuthBackend` SANS `resource_server_url` (aucun contrôle).
//!   Seul le vault (via `MCPServer` + `AuthSettings.resource_server_url`)
//!   exige `resource` égale à l'URL de ressource (comparaison à `/` final
//!   près, valeur non-URL = rejet comme le SDK).
//!
//!   `expected_resource = None` reproduit les passerelles,
//!   `Some(url)` reproduit le vault.
//! * jetons opaques sans `iss`/`aud` embarqués : l'isolation par service vient
//!   du chemin `etat.json` configuré par service (un magasin = un service).
//!
//! Garanties :
//! * lecture à chaque requête, JAMAIS de cache (une révocation/rotation
//!   Python est visible dès la requête suivante — aucun jeton révoqué accepté) ;
//! * JAMAIS d'écriture (ni `etat.json`, ni `.lock`, ni `.tmp`) — le verrou
//!   `flock` exclusif du producteur Python n'est jamais pris : Python lit lui
//!   aussi sans verrou (`_lire` direct) et le rename atomique garantit
//!   ancien-ou-nouveau fichier complet, jamais partiel ;
//! * fail-closed : fichier absent/illisible/trop gros, JSON invalide, forme
//!   inattendue, jeton inconnu/expiré/mal formé → `None` (401 côté middleware),
//!   jamais d'exception, jamais de valeur dans les logs (`Debug` redacté,
//!   aucun jeton stocké — seul le chemin est conservé).

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::bearer::AccessTokenResolver;
use crate::oauth::MemoryStore;

/// Taille maximale lue (`etat.json` réel ≃ 1–2 Kio ; au-delà = fail-closed).
const MAX_ETAT_BYTES: u64 = 8 * 1024 * 1024;

/// Résolveur READ-ONLY d'un `etat.json` Python (un par service).
#[derive(Clone)]
pub struct FileStore {
    etat_path: PathBuf,
    /// `None` = parité passerelles (aucun contrôle `resource`) ;
    /// `Some(url)` = parité vault (exige `resource` égale, `/` final ignoré).
    expected_resource: Option<String>,
}

impl std::fmt::Debug for FileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileStore")
            .field("etat_path", &self.etat_path)
            .field("expected_resource", &self.expected_resource)
            .finish()
    }
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

/// Compare à `/` final près, comme le SDK (`removesuffix("/")`).
/// Valeur absente, vide ou non-URL = rejet (le SDK lève `ValidationError`).
fn resource_matches(stored: Option<&str>, expected: &str) -> bool {
    let Some(s) = stored else { return false };
    if s.is_empty() {
        return false;
    }
    if url::Url::parse(s).is_err() {
        return false;
    }
    s.trim_end_matches('/') == expected
}

impl FileStore {
    /// Nouveau pont vers `etat_path` (ex. `/opt/calendar-mcp/oauth/etat.json`).
    /// Sans contrôle `resource` (parité des 5 passerelles) ; voir
    /// [`FileStore::with_expected_resource`] pour la parité vault.
    pub fn new(etat_path: impl AsRef<Path>) -> Self {
        Self {
            etat_path: etat_path.as_ref().to_path_buf(),
            expected_resource: None,
        }
    }

    /// Exige `resource` égale à `resource` (parité vault). `""` = rejet
    /// systématique des opaques (fail-closed, jamais fail-open).
    pub fn with_expected_resource(mut self, resource: impl Into<String>) -> Self {
        let r: String = resource.into();
        self.expected_resource = Some(r.trim_end_matches('/').to_string());
        self
    }

    /// Chemin configuré (information seule, jamais une valeur secrète).
    pub fn etat_path(&self) -> &Path {
        &self.etat_path
    }

    async fn resolve_inner(&self, token: &str) -> Option<(String, HashSet<String>)> {
        if token.is_empty() {
            return None;
        }
        let meta = tokio::fs::metadata(&self.etat_path).await.ok()?;
        if !meta.is_file() || meta.len() > MAX_ETAT_BYTES {
            return None;
        }
        let bytes = tokio::fs::read(&self.etat_path).await.ok()?;
        let root: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        let entry = root.get("acces")?.get(token)?;
        let obj = entry.as_object()?;
        // `expire_a` absent/zéro/non-entier = expiré (parité `_purger`/`lire_acces`).
        let expire_a = obj
            .get("expire_a")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok()))
            })
            .unwrap_or(0);
        if expire_a <= now_s() {
            return None;
        }
        let client_id = obj.get("client_id")?.as_str()?;
        if client_id.is_empty() {
            return None;
        }
        let scopes_v = obj.get("scopes")?.as_array()?;
        let mut scopes = HashSet::with_capacity(scopes_v.len());
        for s in scopes_v {
            scopes.insert(s.as_str()?.to_string());
        }
        if let Some(expected) = &self.expected_resource {
            let stored = obj.get("resource").and_then(|v| v.as_str());
            if !resource_matches(stored, expected) {
                return None;
            }
        }
        Some((client_id.to_string(), scopes))
    }
}

#[async_trait::async_trait]
impl AccessTokenResolver for FileStore {
    async fn resolve(&self, token: &str) -> Option<(String, HashSet<String>)> {
        self.resolve_inner(token).await
    }
}

/// Coexistence mémoire (jetons émis par le Rust lui-même) OU fichier
/// (sessions Python existantes). `file = None` = strictement le comportement
/// v0.2 (`MemoryStore` seul).
#[derive(Debug, Clone)]
pub struct ChainedResolver {
    memory: Arc<MemoryStore>,
    file: Option<Arc<FileStore>>,
}

impl ChainedResolver {
    pub fn new(memory: Arc<MemoryStore>, file: Option<Arc<FileStore>>) -> Self {
        Self { memory, file }
    }

    /// Mémoire seule (sans pont fichier).
    pub fn memory_only(memory: Arc<MemoryStore>) -> Self {
        Self { memory, file: None }
    }
}

#[async_trait::async_trait]
impl AccessTokenResolver for ChainedResolver {
    async fn resolve(&self, token: &str) -> Option<(String, HashSet<String>)> {
        if let Some(hit) = self.memory.resolve(token).await {
            return Some(hit);
        }
        if let Some(file) = &self.file {
            return file.resolve(token).await;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempEtat {
        dir: PathBuf,
    }

    impl TempEtat {
        fn new(test: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "mcp-filestore-{}-{}-{}",
                test,
                std::process::id(),
                SEQ.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self { dir }
        }

        fn path(&self) -> PathBuf {
            self.dir.join("etat.json")
        }

        /// Écriture atomique tmp+rename (miroir `_ecrire_atomique` Python).
        fn write(&self, content: &str) {
            let tmp = self.dir.join("etat.json.tmp");
            std::fs::write(&tmp, content).unwrap();
            std::fs::rename(&tmp, self.path()).unwrap();
        }

        fn read_bytes(&self) -> Vec<u8> {
            std::fs::read(self.path()).unwrap()
        }
    }

    impl Drop for TempEtat {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn acces_entry(
        client: &str,
        scopes: &[&str],
        expire_a: serde_json::Value,
    ) -> serde_json::Value {
        serde_json::json!({
            "jeton": "JAMIAS-LOGGE",
            "client_id": client,
            "scopes": scopes,
            "resource": serde_json::Value::Null,
            "expire_a": expire_a,
        })
    }

    fn doc(acces: serde_json::Value) -> String {
        serde_json::json!({
            "demandes": {}, "codes": {},
            "acces": acces, "rafraichissements": {},
        })
        .to_string()
    }

    fn future() -> serde_json::Value {
        serde_json::json!(9_999_999_999i64)
    }

    #[tokio::test]
    async fn accept_valid_returns_client_and_scopes() {
        let t = TempEtat::new("accept");
        // Valeurs 100 % synthétiques.
        let tok = "synthetique-acces-valide-0123456789ab";
        let mut acces = serde_json::Map::new();
        acces.insert(
            tok.to_string(),
            acces_entry("client-synth", &["t:lecture", "t:ecriture"], future()),
        );
        t.write(&doc(serde_json::Value::Object(acces)));
        let store = FileStore::new(t.path());
        let (client, scopes) = store.resolve(tok).await.unwrap();
        assert_eq!(client, "client-synth");
        assert!(scopes.contains("t:lecture"));
        assert!(scopes.contains("t:ecriture"));
        // Le resolve n'écrit jamais : octets inchangés.
        let before = t.read_bytes();
        assert!(store.resolve(tok).await.is_some());
        assert!(store
            .resolve("inconnu-synth-0123456789abcdef")
            .await
            .is_none());
        assert_eq!(t.read_bytes(), before);
    }

    #[tokio::test]
    async fn reject_unknown_and_empty() {
        let t = TempEtat::new("unknown");
        t.write(&doc(serde_json::json!({})));
        let store = FileStore::new(t.path());
        assert!(store
            .resolve("inconnu-synth-0123456789abcdef")
            .await
            .is_none());
        assert!(store.resolve("").await.is_none());
    }

    #[tokio::test]
    async fn reject_expired_and_missing_expire() {
        let t = TempEtat::new("expiry");
        let now = now_s();
        let mut acces = serde_json::Map::new();
        acces.insert(
            "synthetique-expire-0000000000000001".to_string(),
            acces_entry("c", &["t:lecture"], serde_json::json!(now as i64 - 10)),
        );
        acces.insert(
            "synthetique-expire-0000000000000002".to_string(),
            acces_entry("c", &["t:lecture"], serde_json::json!(now)),
        );
        let mut sans_expire = acces_entry("c", &["t:lecture"], future());
        sans_expire.as_object_mut().unwrap().remove("expire_a");
        acces.insert(
            "synthetique-sans-expire-0000000001".to_string(),
            sans_expire,
        );
        let mut expire_str = acces_entry("c", &["t:lecture"], future());
        *expire_str.get_mut("expire_a").unwrap() = serde_json::json!("bientot");
        acces.insert("synthetique-expire-str-00000001".to_string(), expire_str);
        t.write(&doc(serde_json::Value::Object(acces)));
        let store = FileStore::new(t.path());
        for tok in [
            "synthetique-expire-0000000000000001",
            "synthetique-expire-0000000000000002",
            "synthetique-sans-expire-0000000001",
            "synthetique-expire-str-00000001",
        ] {
            assert!(store.resolve(tok).await.is_none(), "{tok}");
        }
    }

    #[tokio::test]
    async fn reject_absent_file_fail_closed() {
        let t = TempEtat::new("absent");
        let store = FileStore::new(t.path()); // jamais écrit
        assert!(store
            .resolve("nimporte-quoi-synth-0123456789")
            .await
            .is_none());
    }

    #[tokio::test]
    async fn reject_corrupt_and_wrong_shapes() {
        let t = TempEtat::new("corrupt");
        let store = FileStore::new(t.path());
        // JSON invalide + tronqué.
        for bad in ["{pas du json", "{\"acces\": {\"x\":", ""] {
            t.write(bad);
            assert!(store.resolve("x").await.is_none(), "{bad}");
        }
        // Racine non-objet.
        t.write("[1,2]");
        assert!(store.resolve("x").await.is_none());
        // `acces` absent / non-objet.
        t.write(&serde_json::json!({"demandes": {}}).to_string());
        assert!(store.resolve("x").await.is_none());
        t.write(&serde_json::json!({"acces": []}).to_string());
        assert!(store.resolve("x").await.is_none());
        // Entrée non-objet / champs mal typés.
        let mut acces = serde_json::Map::new();
        acces.insert("t1".to_string(), serde_json::json!("chaine"));
        let mut e2 = acces_entry("c", &["t:lecture"], future());
        *e2.get_mut("client_id").unwrap() = serde_json::json!(42);
        acces.insert("t2".to_string(), e2);
        let mut e3 = acces_entry("c", &["t:lecture"], future());
        *e3.get_mut("scopes").unwrap() = serde_json::json!("t:lecture");
        acces.insert("t3".to_string(), e3);
        let mut e4 = acces_entry("c", &["t:lecture"], future());
        *e4.get_mut("scopes").unwrap() = serde_json::json!(["t:lecture", 7]);
        acces.insert("t4".to_string(), e4);
        let e5 = acces_entry("", &["t:lecture"], future());
        acces.insert("t5".to_string(), e5);
        t.write(&doc(serde_json::Value::Object(acces)));
        for tok in ["t1", "t2", "t3", "t4", "t5"] {
            assert!(store.resolve(tok).await.is_none(), "{tok}");
        }
    }

    #[tokio::test]
    async fn revocation_visible_immediately_no_cache() {
        let t = TempEtat::new("revoke");
        let tok = "synthetique-revoque-0123456789000001";
        let mut acces = serde_json::Map::new();
        acces.insert(tok.to_string(), acces_entry("c", &["t:lecture"], future()));
        t.write(&doc(serde_json::Value::Object(acces)));
        let store = FileStore::new(t.path());
        assert!(store.resolve(tok).await.is_some());
        // Rotation/révocation Python : réécriture SANS le jeton.
        t.write(&doc(serde_json::json!({})));
        assert!(store.resolve(tok).await.is_none());
        // … puis avec un jeton expiré : toujours refusé.
        let mut acces2 = serde_json::Map::new();
        acces2.insert(
            tok.to_string(),
            acces_entry("c", &["t:lecture"], serde_json::json!(1)),
        );
        t.write(&doc(serde_json::Value::Object(acces2)));
        assert!(store.resolve(tok).await.is_none());
    }

    #[tokio::test]
    async fn resource_enforcement_parity_vault_vs_gateways() {
        let t = TempEtat::new("resource");
        let tok = "synthetique-ressource-01234567890001";
        let mk = |resource: serde_json::Value| {
            let mut e = acces_entry("c", &["mcp:lecture"], future());
            *e.get_mut("resource").unwrap() = resource;
            let mut acces = serde_json::Map::new();
            acces.insert(tok.to_string(), e);
            doc(serde_json::Value::Object(acces))
        };
        let expected = "https://ressource.example/mcp";
        let strict = FileStore::new(t.path()).with_expected_resource(expected);
        // Égal + variante `/` final : acceptés.
        t.write(&mk(serde_json::json!("https://ressource.example/mcp")));
        assert!(strict.resolve(tok).await.is_some());
        t.write(&mk(serde_json::json!("https://ressource.example/mcp/")));
        assert!(strict.resolve(tok).await.is_some());
        // Incohérent / absent / vide / non-URL : refusés (parité SDK).
        for bad in [
            serde_json::json!("https://autre.example/mcp"),
            serde_json::Value::Null,
            serde_json::json!(""),
            serde_json::json!("pas-une-url"),
        ] {
            t.write(&mk(bad));
            assert!(strict.resolve(tok).await.is_none());
        }
        // Passerelles (`None`) : resource quelconque acceptée (parité).
        let lax = FileStore::new(t.path());
        t.write(&mk(serde_json::Value::Null));
        assert!(lax.resolve(tok).await.is_some());
        t.write(&mk(serde_json::json!("https://nimporte.example/x")));
        assert!(lax.resolve(tok).await.is_some());
    }

    #[tokio::test]
    async fn concurrent_reads_during_atomic_rewrites_never_panic() {
        use tokio::task::JoinSet;
        let t = TempEtat::new("concurrent");
        let tok_a = "synthetique-conc-a-0123456789000001";
        let tok_b = "synthetique-conc-b-0123456789000002";
        let doc_a = {
            let mut acces = serde_json::Map::new();
            acces.insert(
                tok_a.to_string(),
                acces_entry("c", &["t:lecture"], future()),
            );
            doc(serde_json::Value::Object(acces))
        };
        let doc_b = {
            let mut acces = serde_json::Map::new();
            acces.insert(
                tok_b.to_string(),
                acces_entry("c", &["t:lecture"], future()),
            );
            doc(serde_json::Value::Object(acces))
        };
        t.write(&doc_a);
        let store = Arc::new(FileStore::new(t.path()));
        let mut set = JoinSet::new();
        // Écrivain : bascules atomiques tmp+rename (comme Python).
        let path = t.path();
        set.spawn(async move {
            for i in 0..50 {
                let tmp = path.with_extension("json.tmp");
                let content = if i % 2 == 0 { &doc_a } else { &doc_b };
                std::fs::write(&tmp, content).unwrap();
                std::fs::rename(&tmp, &path).unwrap();
            }
        });
        // Lecteurs : chaque réponse doit être cohérente (A ou B, jamais d'erreur).
        for _ in 0..8 {
            let s = Arc::clone(&store);
            let (a, b) = (tok_a.to_string(), tok_b.to_string());
            set.spawn(async move {
                for _ in 0..50 {
                    let ra = s.resolve(&a).await;
                    let rb = s.resolve(&b).await;
                    // Exclusion mutuelle : un seul des deux existe à la fois.
                    assert!(!(ra.is_some() && rb.is_some()));
                    for hit in [ra, rb].into_iter().flatten() {
                        assert_eq!(hit.0, "c");
                        assert!(hit.1.contains("t:lecture"));
                    }
                }
            });
        }
        while set.join_next().await.is_some() {}
        // État final déterministe : dernier écrit = doc_b (i=49 impair).
        assert!(store.resolve(tok_b).await.is_some());
        assert!(store.resolve(tok_a).await.is_none());
    }

    #[tokio::test]
    async fn chained_memory_or_file() {
        let t = TempEtat::new("chained");
        let file_tok = "synthetique-chaine-fichier-00000001";
        let mut acces = serde_json::Map::new();
        acces.insert(
            file_tok.to_string(),
            acces_entry("client-fichier", &["t:lecture"], future()),
        );
        t.write(&doc(serde_json::Value::Object(acces)));
        let memory = Arc::new(MemoryStore::default());
        // Jeton mémoire émis par le magasin lui-même (100 % synthétique).
        let (mem_tok, _) = memory
            .put_tokens("client-memoire", &["t:lecture".to_string()])
            .await;
        let chained = ChainedResolver::new(
            Arc::clone(&memory),
            Some(Arc::new(FileStore::new(t.path()))),
        );
        assert_eq!(chained.resolve(&mem_tok).await.unwrap().0, "client-memoire");
        assert_eq!(chained.resolve(file_tok).await.unwrap().0, "client-fichier");
        assert!(chained
            .resolve("inconnu-synth-0000000000000001")
            .await
            .is_none());
        // Sans fichier : mémoire seule (comportement v0.2).
        let strict = ChainedResolver::memory_only(memory);
        assert!(strict.resolve(&mem_tok).await.is_some());
        assert!(strict.resolve(file_tok).await.is_none());
    }

    #[tokio::test]
    async fn debug_never_holds_token_values() {
        let t = TempEtat::new("debug");
        let store = FileStore::new(t.path()).with_expected_resource("https://r.example/mcp");
        let dbg = format!("{store:?}");
        assert!(dbg.contains("etat.json"));
        assert!(!dbg.contains("synthetique"));
    }
}
