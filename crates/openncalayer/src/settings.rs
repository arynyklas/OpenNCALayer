//! `settings.json` of the data directory ([`oncl_desktop::settings`]): the `recentKeyStores`
//! (migrating legacy `recentPath`) of the key store dialogs and the settings the daemon starts
//! with; [`LiveProxyTransport`] takes a proxy the settings window saves while the daemon runs.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{PoisonError, RwLock};

use oncl_desktop::ProxySetting;
use oncl_desktop::settings::{self, Settings};
use oncl_flows::{MAX_RECENT_KEYSTORES, RecentKeyStore, RecentPathStore, StorageKind};
use oncl_pki::http::{HttpError, HttpReply, HttpRequest, HttpTransport, UreqTransport};
use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

const RECENT_PATH: &str = "recentPath";
const RECENT_KEY_STORES: &str = "recentKeyStores";

/// `recentKeyStores` (migrating legacy `recentPath`) of `settings.json` as a
/// [`RecentPathStore`]. The file's other keys are kept as they are.
pub struct JsonSettings {
    path: PathBuf,
}

impl JsonSettings {
    /// Settings kept in the file `path`; the file and its directory are created on first save.
    pub fn new(path: PathBuf) -> Self {
        JsonSettings { path }
    }
}

fn format_utc_iso8601(dt: OffsetDateTime) -> Option<String> {
    dt.to_offset(UtcOffset::UTC).format(&Rfc3339).ok()
}

fn parse_iso8601_utc(s: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s.trim(), &Rfc3339)
        .ok()
        .map(|dt| dt.to_offset(UtcOffset::UTC))
}

/// Infers the file storage kind from a path's extension: `.jks` (case-insensitive) ->
/// [`StorageKind::Jks`], anything else -> [`StorageKind::Pkcs12`].
fn infer_storage_from_path(path: &str) -> StorageKind {
    if Path::new(path.trim())
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("jks"))
    {
        StorageKind::Jks
    } else {
        StorageKind::Pkcs12
    }
}

/// Whether `path` should be offered in the storage dialog's recent key stores list.
///
/// Device namespace paths (Windows `\\.\pipe\…`, `\??\…`, `\\?\GLOBALROOT\…`) are always
/// rejected without touching the filesystem. Network/UNC paths are kept without calling
/// `std::fs::metadata` so offline VPN/SMB shares neither hang dialog opening nor trigger
/// unsolicited NTLM probes. Local non-device paths are verified to exist as regular files.
fn is_usable_recent_path(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    if oncl_flows::is_device_path(text) {
        return false;
    }
    if oncl_flows::is_network_path(text) {
        return true;
    }
    std::fs::metadata(path).is_ok_and(|m| m.is_file())
}

fn encode_recent(entry: &RecentKeyStore) -> Option<Value> {
    if !RecentKeyStore::is_supported(entry.storage) {
        return None;
    }
    let path = entry.path.to_str()?;
    if path.trim().is_empty() || oncl_flows::is_device_path(path) {
        return None;
    }
    let mut obj = Map::new();
    obj.insert("path".to_owned(), Value::String(path.to_owned()));
    obj.insert(
        "storage".to_owned(),
        Value::String(entry.storage.name().to_owned()),
    );
    if RecentKeyStore::has_details(entry.storage) {
        if let Some(cn) = entry
            .common_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert("CN".to_owned(), Value::String(cn.to_owned()));
        }
        if let Some(org) = entry
            .organization
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert("O".to_owned(), Value::String(org.to_owned()));
        }
        if let Some(nb) = entry.not_before.and_then(format_utc_iso8601) {
            obj.insert("notBefore".to_owned(), Value::String(nb));
        }
        if let Some(na) = entry.not_after.and_then(format_utc_iso8601) {
            obj.insert("notAfter".to_owned(), Value::String(na));
        }
    }
    Some(Value::Object(obj))
}

fn decode_recent(value: &Value) -> Option<RecentKeyStore> {
    match value {
        Value::String(path) => {
            if path.trim().is_empty() || oncl_flows::is_device_path(path) {
                return None;
            }
            let storage = infer_storage_from_path(path);
            RecentKeyStore::from_path(PathBuf::from(path), storage)
        }
        Value::Object(obj) => {
            let path = obj.get("path")?.as_str()?;
            if path.trim().is_empty() || oncl_flows::is_device_path(path) {
                return None;
            }
            let storage = match obj.get("storage") {
                None | Some(Value::Null) => infer_storage_from_path(path),
                Some(v) => StorageKind::from_name(v.as_str()?)?,
            };
            let mut entry = RecentKeyStore::from_path(PathBuf::from(path), storage)?;
            if RecentKeyStore::has_details(storage) {
                entry.common_name = obj
                    .get("CN")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                entry.organization = obj
                    .get("O")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                entry.not_before = obj
                    .get("notBefore")
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_utc);
                entry.not_after = obj
                    .get("notAfter")
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_utc);
            }
            Some(entry)
        }
        _ => None,
    }
}

fn read_raw_recent(object: &Map<String, Value>) -> Vec<RecentKeyStore> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if let Some(arr) = object.get(RECENT_KEY_STORES).and_then(Value::as_array) {
        for value in arr {
            if let Some(entry) = decode_recent(value) {
                let key = settings::normalize_keystore_path(&entry.path);
                if seen.insert(key) {
                    out.push(entry);
                }
            }
        }
        return out;
    }
    if let Some(path) = object
        .get(RECENT_PATH)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && !oncl_flows::is_device_path(s))
        && let Some(entry) =
            RecentKeyStore::from_path(PathBuf::from(path), infer_storage_from_path(path))
    {
        out.push(entry);
    }
    out
}

impl RecentPathStore for JsonSettings {
    fn load(&self) -> Option<PathBuf> {
        match settings::read(&self.path) {
            Ok(Some(settings)) => read_raw_recent(&settings)
                .into_iter()
                .next()
                .map(|e| e.path),
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(path = %self.path.display(), error = %e, "cannot read settings");
                None
            }
        }
    }

    fn save(&self, p: &Path) {
        let storage = p
            .to_str()
            .map(infer_storage_from_path)
            .unwrap_or(StorageKind::Pkcs12);
        if let Some(entry) = RecentKeyStore::from_path(p.to_path_buf(), storage) {
            self.save_recent(&entry);
        }
    }

    fn load_recent(&self) -> Vec<RecentKeyStore> {
        let object = match settings::read(&self.path) {
            Ok(Some(object)) => object,
            Ok(None) => return Vec::new(),
            Err(e) => {
                tracing::warn!(path = %self.path.display(), error = %e, "cannot read settings");
                return Vec::new();
            }
        };
        read_raw_recent(&object)
            .into_iter()
            .filter(|entry| is_usable_recent_path(&entry.path))
            .take(MAX_RECENT_KEYSTORES)
            .collect()
    }

    fn save_recent(&self, entry: &RecentKeyStore) {
        if !RecentKeyStore::is_supported(entry.storage) || entry.path.as_os_str().is_empty() {
            return;
        }
        let Some(path_str) = entry.path.to_str() else {
            tracing::warn!("key store path is not valid Unicode; not remembered");
            return;
        };
        if oncl_flows::is_device_path(path_str) {
            return;
        }
        let Some(encoded_new) = encode_recent(entry) else {
            return;
        };
        let new_key = settings::normalize_keystore_path(&entry.path);
        let saved = settings::update(&self.path, |settings| {
            let mut entries = read_raw_recent(settings);
            entries.retain(|e| settings::normalize_keystore_path(&e.path) != new_key);
            // Keep up to `settings::RECENT_FILES` (10) on disk so Workspace's entries 6–10
            // are never truncated when the storage dialog saves; `load_recent` caps its
            // return list at `MAX_RECENT_KEYSTORES` (5).
            let mut values = Vec::with_capacity(settings::RECENT_FILES);
            values.push(encoded_new);
            for existing in entries {
                if values.len() >= settings::RECENT_FILES {
                    break;
                }
                if let Some(v) = encode_recent(&existing) {
                    values.push(v);
                }
            }
            settings.insert(RECENT_KEY_STORES.to_owned(), Value::Array(values));
            settings.remove(RECENT_PATH);
        });
        if let Err(e) = saved {
            tracing::warn!(path = %self.path.display(), error = %e, "cannot write settings");
        }
    }

    fn remove_recent(&self, path: &Path) {
        if path.as_os_str().is_empty() {
            return;
        }
        let target_key = settings::normalize_keystore_path(path);
        let saved = settings::update(&self.path, |settings| {
            let had_array = settings
                .get(RECENT_KEY_STORES)
                .and_then(Value::as_array)
                .is_some();
            let legacy_matches = settings
                .get(RECENT_PATH)
                .and_then(Value::as_str)
                .is_some_and(|p| settings::normalize_keystore_path(Path::new(p)) == target_key);
            if !had_array && !legacy_matches {
                return;
            }
            let mut entries = read_raw_recent(settings);
            entries.retain(|e| settings::normalize_keystore_path(&e.path) != target_key);
            if entries.is_empty() {
                settings.remove(RECENT_KEY_STORES);
            } else {
                let values: Vec<Value> = entries.iter().filter_map(encode_recent).collect();
                settings.insert(RECENT_KEY_STORES.to_owned(), Value::Array(values));
            }
            settings.remove(RECENT_PATH);
        });
        if let Err(e) = saved {
            tracing::warn!(path = %self.path.display(), error = %e, "cannot write settings");
        }
    }
}

/// The settings in the file `path`; the defaults (logged) if it cannot be read.
pub fn load_settings(path: &Path) -> Settings {
    Settings::load(path).unwrap_or_else(|e| {
        tracing::warn!(path = %path.display(), error = %e, "cannot read settings; using the defaults");
        Settings::default()
    })
}

/// With feature `e2e-prompter` (test builds, never releases): a PEM file of CA certificates
/// the daemon's and the plugins' HTTPS trusts on top of the webpki roots.
#[cfg(feature = "e2e-prompter")]
pub const E2E_EXTRA_CA_VAR: &str = "ONCL_E2E_EXTRA_CA";

/// The CA certificates (DER) of the file in [`E2E_EXTRA_CA_VAR`], read once; none if the
/// variable is unset, or the file unreadable (logged).
#[cfg(feature = "e2e-prompter")]
fn e2e_extra_ca() -> &'static [Vec<u8>] {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use std::sync::LazyLock;

    static EXTRA: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
        let Some(path) = std::env::var_os(E2E_EXTRA_CA_VAR) else {
            return Vec::new();
        };
        let certs = CertificateDer::pem_file_iter(&path)
            .and_then(|certs| certs.collect::<Result<Vec<_>, _>>());
        match certs {
            Ok(certs) if !certs.is_empty() => certs.into_iter().map(|c| c.to_vec()).collect(),
            Ok(_) => {
                tracing::error!(path = %Path::new(&path).display(), "{E2E_EXTRA_CA_VAR}: no certificate");
                Vec::new()
            }
            Err(e) => {
                tracing::error!(path = %Path::new(&path).display(), error = %e, "{E2E_EXTRA_CA_VAR}: unreadable");
                Vec::new()
            }
        }
    });
    &EXTRA
}

/// The daemon's [`UreqTransport`] through `proxy`; with feature `e2e-prompter`, trusting the
/// CA of [`E2E_EXTRA_CA_VAR`] too.
pub fn daemon_transport(proxy: ProxySetting) -> UreqTransport {
    let transport = UreqTransport::with_proxy(proxy);
    #[cfg(feature = "e2e-prompter")]
    let transport = match e2e_extra_ca() {
        [] => transport,
        extra => transport.with_extra_roots(extra),
    };
    transport
}

/// The daemon's HTTP transport (time stamps, OCSP, CRL, plugins): [`daemon_transport`]
/// through the proxy of the settings, which [`LiveProxyTransport::set_proxy`] changes for
/// the requests that start afterwards.
#[derive(Debug)]
pub struct LiveProxyTransport {
    current: RwLock<UreqTransport>,
}

impl LiveProxyTransport {
    /// A transport through `proxy`.
    pub fn new(proxy: ProxySetting) -> Self {
        LiveProxyTransport {
            current: RwLock::new(daemon_transport(proxy)),
        }
    }

    /// Goes through `proxy` from now on.
    pub fn set_proxy(&self, proxy: ProxySetting) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = daemon_transport(proxy);
    }

    /// The transport of a request starting now.
    fn transport(&self) -> UreqTransport {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl HttpTransport for LiveProxyTransport {
    fn send(&self, request: &HttpRequest<'_>) -> Result<HttpReply, HttpError> {
        self.transport().send(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// `http://` URL of a server that answers one request with `200 ok`.
    fn serve_once() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        url
    }

    #[test]
    fn a_saved_proxy_applies_to_later_requests() {
        let url = serve_once();
        let http = LiveProxyTransport::new(ProxySetting::Manual("socks5://127.0.0.1:1".to_owned()));
        // An unusable proxy fails the request without connecting directly.
        let e = http.get(&url).unwrap_err();
        assert!(e.message.contains("proxy"), "{e}");
        http.set_proxy(ProxySetting::None);
        let reply = http.get(&url).unwrap();
        assert_eq!(
            (reply.status, reply.body.as_slice()),
            (200, b"ok".as_slice())
        );
    }

    #[test]
    fn other_keys_are_kept_and_garbage_is_replaced() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("sub").join("settings.json");
        let s = JsonSettings::new(f.clone());
        s.save(Path::new("a.p12"));
        fs::write(&f, r#"{"other": 1, "recentPath": "a.p12"}"#).unwrap();
        s.save(Path::new("b.p12"));
        let v: Value = serde_json::from_slice(&fs::read(&f).unwrap()).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "other": 1,
                "recentKeyStores": [
                    {"path": "b.p12", "storage": "PKCS12"},
                    {"path": "a.p12", "storage": "PKCS12"}
                ]
            })
        );

        fs::write(&f, "[").unwrap();
        assert_eq!(s.load(), None);
        s.save(Path::new("c.p12"));
        assert_eq!(s.load(), Some(PathBuf::from("c.p12")));
    }

    #[test]
    fn recent_path_and_settings_share_the_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("settings.json");
        let recent = JsonSettings::new(f.clone());
        recent.save(Path::new("k.p12"));
        let settings = Settings {
            locale: Some("en".to_owned()),
            autostart: true,
            proxy: ProxySetting::None,
            ..Settings::default()
        };
        settings.save(&f).unwrap();
        recent.save(Path::new("l.p12"));
        assert_eq!(load_settings(&f), settings);
        assert_eq!(recent.load(), Some(PathBuf::from("l.p12")));

        fs::write(&f, "{").unwrap();
        assert_eq!(load_settings(&f), Settings::default());
    }

    #[test]
    fn migrates_legacy_recent_path_and_coexists_with_string_entries() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("settings.json");
        let legacy_file = d.path().join("legacy.p12");
        let string_file = d.path().join("string.p12");
        fs::write(&legacy_file, b"p12").unwrap();
        fs::write(&string_file, b"p12").unwrap();

        // Legacy `recentPath` migrates on read when `recentKeyStores` is absent.
        fs::write(
            &f,
            serde_json::to_vec(&serde_json::json!({
                "recentPath": legacy_file.to_str().unwrap()
            }))
            .unwrap(),
        )
        .unwrap();
        let s = JsonSettings::new(f.clone());
        let loaded = s.load_recent();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].path, legacy_file);
        assert_eq!(loaded[0].storage, StorageKind::Pkcs12);
        assert_eq!(loaded[0].common_name, None);

        // Saving a new rich entry removes legacy `recentPath` and keeps migrated entry.
        let nb = time::macros::datetime!(2025-01-01 00:00:00 UTC);
        let na = time::macros::datetime!(2026-01-01 00:00:00 UTC);
        s.save_recent(&RecentKeyStore {
            path: string_file.clone(),
            storage: StorageKind::Pkcs12,
            common_name: Some("IVANOV IVAN".to_owned()),
            organization: Some("ACME LLP".to_owned()),
            not_before: Some(nb),
            not_after: Some(na),
        });
        let raw: Value = serde_json::from_slice(&fs::read(&f).unwrap()).unwrap();
        assert!(raw.get(RECENT_PATH).is_none(), "legacy recentPath removed");
        let loaded = s.load_recent();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].path, string_file);
        assert_eq!(loaded[0].common_name.as_deref(), Some("IVANOV IVAN"));
        assert_eq!(loaded[0].organization.as_deref(), Some("ACME LLP"));
        assert_eq!(loaded[0].not_before, Some(nb));
        assert_eq!(loaded[0].not_after, Some(na));
        assert_eq!(loaded[1].path, legacy_file);

        // Coexistence with legacy string entries written by Workspace `Remembered`.
        fs::write(
            &f,
            serde_json::to_vec(&serde_json::json!({
                "recentKeyStores": [
                    string_file.to_str().unwrap(),
                    {
                        "path": legacy_file.to_str().unwrap(),
                        "storage": "PKCS12",
                        "CN": "PETROV PETR"
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let loaded = s.load_recent();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].path, string_file);
        assert_eq!(loaded[0].storage, StorageKind::Pkcs12);
        assert_eq!(loaded[0].common_name, None);
        assert_eq!(loaded[1].path, legacy_file);
        assert_eq!(loaded[1].common_name.as_deref(), Some("PETROV PETR"));
    }

    #[test]
    fn deduplicates_caps_at_five_filters_missing_and_strips_jks_details() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("settings.json");
        let s = JsonSettings::new(f.clone());

        let mut files = Vec::new();
        for i in 0..7 {
            let p = d.path().join(format!("k{i}.p12"));
            fs::write(&p, b"p12").unwrap();
            files.push(p);
        }
        let jks = d.path().join("store.jks");
        fs::write(&jks, b"jks").unwrap();
        let subdir = d.path().join("dir.p12");
        fs::create_dir(&subdir).unwrap();

        for p in &files {
            s.save_recent(&RecentKeyStore {
                path: p.clone(),
                storage: StorageKind::Pkcs12,
                common_name: Some(p.file_name().unwrap().to_string_lossy().into_owned()),
                organization: None,
                not_before: None,
                not_after: None,
            });
        }
        // Cap of MAX_RECENT_KEYSTORES (5), most recent first.
        let loaded = s.load_recent();
        assert_eq!(loaded.len(), MAX_RECENT_KEYSTORES);
        assert_eq!(loaded[0].path, files[6]);
        assert_eq!(loaded[4].path, files[2]);

        // Deduplicates normalized path (`./k4.p12` / `sub/../k4.p12`) and moves it to index 0.
        let unnormalized = d.path().join("dir.p12").join("..").join("k4.p12");
        s.save_recent(&RecentKeyStore {
            path: unnormalized,
            storage: StorageKind::Pkcs12,
            common_name: Some("UPDATED".to_owned()),
            organization: None,
            not_before: None,
            not_after: None,
        });
        let loaded = s.load_recent();
        assert_eq!(loaded.len(), MAX_RECENT_KEYSTORES);
        assert_eq!(loaded[0].common_name.as_deref(), Some("UPDATED"));
        assert!(
            loaded
                .iter()
                .filter(|e| e.path.file_name() == Some(std::ffi::OsStr::new("k4.p12")))
                .count()
                == 1
        );

        // JKS strips certificate details on write.
        s.save_recent(&RecentKeyStore {
            path: jks.clone(),
            storage: StorageKind::Jks,
            common_name: Some("MUST NOT BE SAVED".to_owned()),
            organization: Some("ORG".to_owned()),
            not_before: Some(time::macros::datetime!(2025-01-01 00:00:00 UTC)),
            not_after: Some(time::macros::datetime!(2026-01-01 00:00:00 UTC)),
        });
        let raw: Value = serde_json::from_slice(&fs::read(&f).unwrap()).unwrap();
        let jks_json = &raw[RECENT_KEY_STORES][0];
        assert_eq!(jks_json["storage"], "JKS");
        assert!(jks_json.get("CN").is_none());
        assert!(jks_json.get("O").is_none());
        assert!(jks_json.get("notBefore").is_none());
        assert!(jks_json.get("notAfter").is_none());

        // Missing files and directories are filtered out by `load_recent`.
        fs::remove_file(&files[6]).unwrap();
        s.save_recent(&RecentKeyStore::from_path(subdir, StorageKind::Pkcs12).unwrap());
        let loaded = s.load_recent();
        assert!(loaded.iter().all(|e| e.path != files[6]));
        assert!(loaded.iter().all(|e| e.path.is_file()));
    }

    #[test]
    fn remove_recent_removes_matching_path_and_legacy_recent_path() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("settings.json");
        let a = d.path().join("a.p12");
        let b = d.path().join("b.p12");
        fs::write(&a, b"p12").unwrap();
        fs::write(&b, b"p12").unwrap();
        let s = JsonSettings::new(f.clone());

        s.save(&a);
        s.save(&b);
        assert_eq!(s.load_recent().len(), 2);

        // Remove `a` using a lexically equivalent path.
        let alias_a = d.path().join(".").join("a.p12");
        s.remove_recent(&alias_a);
        let loaded = s.load_recent();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].path, b);

        // Removing a legacy `recentPath` deletes it cleanly.
        fs::write(
            &f,
            serde_json::to_vec(&serde_json::json!({
                "other": true,
                "recentPath": a.to_str().unwrap()
            }))
            .unwrap(),
        )
        .unwrap();
        s.remove_recent(&a);
        let raw: Value = serde_json::from_slice(&fs::read(&f).unwrap()).unwrap();
        assert_eq!(raw, serde_json::json!({"other": true}));
        assert!(s.load_recent().is_empty());
        assert_eq!(s.load(), None);
    }

    #[test]
    fn preserves_ten_entries_on_disk_infers_jks_and_handles_unc_and_device_paths() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("settings.json");
        let s = JsonSettings::new(f.clone());

        // Create 12 files and save them: disk keeps 10 (`RECENT_FILES`), `load_recent` returns 5.
        let mut files = Vec::new();
        for i in 0..12 {
            let p = d.path().join(format!("k{i:02}.p12"));
            fs::write(&p, b"p12").unwrap();
            files.push(p);
        }
        for p in &files {
            s.save_recent(&RecentKeyStore::from_path(p.clone(), StorageKind::Pkcs12).unwrap());
        }
        let raw: Value = serde_json::from_slice(&fs::read(&f).unwrap()).unwrap();
        assert_eq!(
            raw[RECENT_KEY_STORES].as_array().unwrap().len(),
            settings::RECENT_FILES
        );
        let loaded = s.load_recent();
        assert_eq!(loaded.len(), MAX_RECENT_KEYSTORES);
        assert_eq!(loaded[0].path, files[11]);
        assert_eq!(loaded[4].path, files[7]);
        // Workspace `Remembered` still sees all 10 entries (including 6..=10).
        let remembered = oncl_desktop::Remembered::load(&f).unwrap();
        assert_eq!(remembered.key_stores.len(), settings::RECENT_FILES);
        assert_eq!(
            PathBuf::from(&remembered.key_stores[9]),
            files[2],
            "entries 6..=10 preserved for Workspace"
        );

        // Plain string `.jks` / `.JKS` entries from Workspace decode as `StorageKind::Jks`.
        let jks_lower = d.path().join("store.jks");
        let jks_upper = d.path().join("UPPER.JKS");
        fs::write(&jks_lower, b"jks").unwrap();
        fs::write(&jks_upper, b"jks").unwrap();
        fs::write(
            &f,
            serde_json::to_vec(&serde_json::json!({
                "recentKeyStores": [
                    jks_lower.to_str().unwrap(),
                    jks_upper.to_str().unwrap()
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let loaded = s.load_recent();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].storage, StorageKind::Jks);
        assert_eq!(loaded[1].storage, StorageKind::Jks);

        // Windows case/slash dedup on save_recent.
        #[cfg(windows)]
        {
            let p12 = d.path().join("CaseTest.p12");
            fs::write(&p12, b"p12").unwrap();
            let alt = p12.to_string_lossy().replace('\\', "/").to_uppercase();
            s.save_recent(&RecentKeyStore::from_path(p12.clone(), StorageKind::Pkcs12).unwrap());
            s.save_recent(
                &RecentKeyStore::from_path(PathBuf::from(&alt), StorageKind::Pkcs12).unwrap(),
            );
            let loaded = s.load_recent();
            let matches = loaded
                .iter()
                .filter(|e| {
                    settings::normalize_keystore_path(&e.path)
                        == settings::normalize_keystore_path(&p12)
                })
                .count();
            assert_eq!(matches, 1, "case/slash alias deduplicated");
        }

        // Network/UNC path is NOT dropped or stalled by `std::fs::metadata`, while Windows
        // device namespace paths are rejected without touching the filesystem.
        let unc = if cfg!(windows) {
            r"\\oncl-offline.invalid\share\keys.p12"
        } else {
            "//oncl-offline.invalid/share/keys.p12"
        };
        let device = r"\\.\pipe\oncl-never-open";
        fs::write(
            &f,
            serde_json::to_vec(&serde_json::json!({
                "recentKeyStores": [
                    {"path": device, "storage": "PKCS12"},
                    {"path": unc, "storage": "PKCS12"}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let started = std::time::Instant::now();
        let loaded = s.load_recent();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "UNC path must not block on metadata"
        );
        assert!(
            loaded.iter().any(|e| e.path == Path::new(unc)),
            "UNC path stays listed: {loaded:?}"
        );
        #[cfg(windows)]
        {
            assert!(
                loaded.iter().all(|e| e.path != Path::new(device)),
                "device path must be rejected"
            );
            // Saving a device path is ignored and never written to disk.
            fs::write(&f, "{}").unwrap();
            s.save_recent(
                &RecentKeyStore::from_path(PathBuf::from(device), StorageKind::Pkcs12).unwrap(),
            );
            let raw: Value = serde_json::from_slice(&fs::read(&f).unwrap()).unwrap();
            assert!(
                raw.get(RECENT_KEY_STORES).is_none(),
                "device path must not be saved: {raw}"
            );
        }
    }
}
