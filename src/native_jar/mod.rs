//! The session cookie on a phone or desktop app, kept between launches.
//!
//! A native build's HTTP client has no browser cookie jar, so without this the
//! session cookie lives in memory and a relaunch signs everyone out. [`init`]
//! gives fullstack's request client a jar that is saved to the platform's
//! secure storage: the Keychain on iOS and macOS, the Keystore on Android, and
//! the OS keyring on Windows and Linux. With `mobile`, a debug build falls back
//! to an encrypted file where that storage is unavailable (the iOS Simulator,
//! an emulator without a Keystore): see [`vault_file`].
//!
//! Adapted from the native store of
//! [dioxus-cookie](https://github.com/rapporian/dioxus-cookie), whose license
//! is in `LICENSE-dioxus-cookie` beside this file. The keyring entry and the
//! vault file keep dioxus-cookie's names, so an app that used it keeps its
//! signed-in session. On a desktop, where one keyring serves every app of a
//! user, the entry also has the app's name: see [`saved_vault`].

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use cookie_store::CookieStore;
use dioxus::fullstack::http::HeaderValue;
use dioxus::fullstack::reqwest::{self, Url, cookie::CookieStore as ReqwestCookieStore};
use serde::{Deserialize, Serialize};

mod tls;

#[cfg(feature = "mobile")]
mod vault_file;

/// dioxus-cookie's keyring entry. A phone gives each app a keyring of its own;
/// a desktop app adds its name (see [`service`]).
const SERVICE: &str = "com.dioxus-cookie.vault";
const KEY: &str = "cookie_vault_v3";

/// dioxus-cookie's vault file, for the fallback.
#[cfg(feature = "mobile")]
const VAULT_FILE: &str = "cookie_vault_v3.json";

/// The saved jar. `http_only` is part of the stored shape, kept so a vault
/// written by dioxus-cookie still reads.
#[derive(Serialize, Deserialize, Default)]
struct Vault {
    cookies: CookieStore,
    http_only: HashMap<String, bool>,
}

/// The jar fullstack's client sends from and saves into.
struct Jar {
    vault: RwLock<Vault>,
    /// Whether the vault lives in the file instead of the keyring.
    #[cfg(feature = "mobile")]
    in_file: RwLock<bool>,
}

static JAR: OnceLock<Arc<Jar>> = OnceLock::new();

impl Jar {
    #[cfg(not(feature = "mobile"))]
    fn load() -> Arc<Self> {
        let vault = saved_vault(
            &service(),
            |service| keyring::Entry::new(service, KEY)?.get_password(),
            |service, json| keyring::Entry::new(service, KEY)?.set_password(json),
        )
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default();
        Arc::new(Self {
            vault: RwLock::new(vault),
        })
    }

    #[cfg(feature = "mobile")]
    fn load(force_file: bool) -> Arc<Self> {
        let (vault, in_file) = Self::read(force_file);
        Arc::new(Self {
            vault: RwLock::new(vault),
            in_file: RwLock::new(in_file),
        })
    }

    /// The saved vault, and whether it lives in the file.
    #[cfg(feature = "mobile")]
    fn read(force_file: bool) -> (Vault, bool) {
        let from_file =
            || vault_file::read(VAULT_FILE).and_then(|json| serde_json::from_str(&json).ok());
        if force_file {
            return (from_file().unwrap_or_default(), true);
        }
        // A file from an earlier run (a simulator) wins.
        if let Some(vault) = from_file() {
            return (vault, true);
        }
        match keyring::Entry::new(SERVICE, KEY) {
            Ok(entry) => match entry.get_password() {
                Ok(json) => {
                    if let Ok(vault) = serde_json::from_str(&json) {
                        return (vault, false);
                    }
                }
                Err(keyring::Error::NoEntry) => {}
                Err(error) => {
                    if keyring_unavailable(&error.to_string()) {
                        return (Vault::default(), true);
                    }
                }
            },
            Err(error) => {
                if keyring_unavailable(&error.to_string()) {
                    return (Vault::default(), true);
                }
            }
        }
        (Vault::default(), false)
    }

    fn vault(&self) -> std::sync::RwLockReadGuard<'_, Vault> {
        self.vault
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn vault_mut(&self) -> std::sync::RwLockWriteGuard<'_, Vault> {
        self.vault
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Saves the vault to the keyring, or the file.
    fn save(&self) -> Result<(), String> {
        let json = serde_json::to_string(&*self.vault()).map_err(|error| error.to_string())?;

        #[cfg(feature = "mobile")]
        if *self
            .in_file
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return vault_file::write(&json, VAULT_FILE)
                .then_some(())
                .ok_or_else(|| "The session file could not be written.".to_string());
        }

        let saved = keyring::Entry::new(&service(), KEY)
            .and_then(|entry| entry.set_password(&json))
            .map_err(|error| error.to_string());
        #[cfg(feature = "mobile")]
        if saved.is_err() {
            *self
                .in_file
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            if vault_file::write(&json, VAULT_FILE) {
                return Ok(());
            }
        }
        saved
    }

    /// Removes the cookie called `name`, wherever it was set.
    fn clear(&self, name: &str) -> Result<(), String> {
        {
            let mut vault = self.vault_mut();
            vault.http_only.remove(name);
            let found = vault
                .cookies
                .iter_unexpired()
                .find(|cookie| cookie.name() == name)
                .map(|cookie| {
                    (
                        cookie.domain().unwrap_or("app.local").to_string(),
                        cookie.path().unwrap_or("/").to_string(),
                    )
                });
            if let Some((domain, path)) = found {
                vault.cookies.remove(&domain, &path, name);
            }
        }
        self.save()
    }
}

impl ReqwestCookieStore for Jar {
    fn set_cookies(&self, headers: &mut dyn Iterator<Item = &HeaderValue>, url: &Url) {
        {
            let mut vault = self.vault_mut();
            for header in headers {
                let Ok(header) = header.to_str() else {
                    continue;
                };
                let _ = vault.cookies.parse(header, url);
                if let Some(name) = cookie_name(header) {
                    if header.to_lowercase().contains("httponly") {
                        vault.http_only.insert(name, true);
                    } else {
                        vault.http_only.remove(&name);
                    }
                }
            }
        }
        // A failed save keeps the session for this run; the next launch is
        // signed out, as it would be with no jar.
        let _ = self.save();
    }

    fn cookies(&self, url: &Url) -> Option<HeaderValue> {
        let vault = self.vault();
        let cookies: Vec<String> = vault
            .cookies
            .get_request_values(url)
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        if cookies.is_empty() {
            None
        } else {
            HeaderValue::from_str(&cookies.join("; ")).ok()
        }
    }
}

/// The service this app's keyring entry is filed under.
#[cfg(feature = "mobile")]
fn service() -> String {
    SERVICE.to_string()
}

#[cfg(not(feature = "mobile"))]
fn service() -> String {
    service_of(std::env::current_exe().ok().as_deref())
}

/// The service of the desktop app whose executable is `exe`.
#[cfg(any(not(feature = "mobile"), test))]
fn service_of(exe: Option<&std::path::Path>) -> String {
    match exe.and_then(|exe| exe.file_stem()) {
        Some(app) => format!("{SERVICE}.{}", app.to_string_lossy().to_lowercase()),
        None => SERVICE.to_string(),
    }
}

/// The vault saved for a desktop app, as JSON.
///
/// Every desktop app used to file its vault under [`SERVICE`] alone. An app
/// writes its vault whole, so signing in to one could sign the user out of the
/// others, and macOS asked for a password before the second app could read what
/// the first had written: before its window opened, at every launch.
///
/// The first launch without an entry of its own takes the shared one over
/// (macOS may ask, once), since a guest's account is lost with its session. It
/// writes its own entry whatever it found, and never looks at the shared one
/// again. That one stays, for apps that have not been updated.
#[cfg(any(not(feature = "mobile"), test))]
fn saved_vault(
    service: &str,
    read: impl Fn(&str) -> keyring::Result<String>,
    write: impl FnOnce(&str, &str) -> keyring::Result<()>,
) -> Option<String> {
    match read(service) {
        Ok(json) => return Some(json),
        Err(keyring::Error::NoEntry) => {}
        // Locked, or refused: nothing is known about the entry.
        Err(_) => return None,
    }
    let shared = read(SERVICE).ok();
    let own = match &shared {
        Some(json) => json.clone(),
        None => serde_json::to_string(&Vault::default()).ok()?,
    };
    // A failed write is tried again with the next cookie.
    let _ = write(service, &own);
    shared
}

/// Installs the saved jar as fullstack's request client. Before launch.
pub(crate) fn init() {
    #[cfg(feature = "mobile")]
    let jar = JAR.get_or_init(|| Jar::load(android_needs_file()));
    #[cfg(not(feature = "mobile"))]
    let jar = JAR.get_or_init(Jar::load);

    // Dioxus 0.8 builds reqwest with `rustls-no-provider` and installs the
    // crypto provider inside `launch()`, after this; a client built without one
    // panics.
    dioxus::fullstack::install_default_crypto_provider();

    let client = reqwest::Client::builder()
        .cookie_store(true)
        .cookie_provider(jar.clone())
        .tls_backend_preconfigured(tls::config())
        .build()
        .expect("the session client builds");
    let _ = dioxus::fullstack::GLOBAL_REQUEST_CLIENT.set(client);
}

/// Removes the cookie called `name` from the saved jar.
pub(crate) fn clear(name: &str) -> Result<(), String> {
    JAR.get()
        .ok_or_else(|| "g3_auth::init was not called.".to_string())?
        .clear(name)
}

/// On Android, sets up the Keystore for `keyring`, and answers whether it
/// failed, so the jar uses the file instead. Elsewhere, `false`.
#[cfg(feature = "mobile")]
fn android_needs_file() -> bool {
    #[cfg(target_os = "android")]
    if let Err(error) = android_keyring::set_android_keyring_credential_builder() {
        eprintln!(
            "g3-auth: the Android Keystore is unavailable ({error}); using the session file."
        );
        return true;
    }
    false
}

/// Whether a keyring error means there is no secure storage at all (a
/// simulator, an emulator), rather than no saved entry.
#[cfg(feature = "mobile")]
fn keyring_unavailable(error: &str) -> bool {
    let error = error.to_lowercase();
    [
        "entitlement",
        "platform secure storage",
        "jni",
        "keystore",
        "ndk-context",
    ]
    .iter()
    .any(|sign| error.contains(sign))
}

/// The name in a `Set-Cookie` header.
fn cookie_name(header: &str) -> Option<String> {
    header
        .split(';')
        .next()?
        .split_once('=')
        .map(|(name, _)| name.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::{SERVICE, cookie_name, saved_vault, service_of};
    use std::{cell::RefCell, collections::HashMap, path::Path};

    #[test]
    fn a_set_cookie_header_names_its_cookie() {
        assert_eq!(
            cookie_name("session=abc; Path=/; HttpOnly").as_deref(),
            Some("session")
        );
        assert_eq!(cookie_name(" store = x").as_deref(), Some("store"));
        assert_eq!(cookie_name("no-value"), None);
    }

    #[test]
    fn a_desktop_apps_entry_has_the_apps_name() {
        let service = |exe: &str| service_of(Some(Path::new(exe)));
        assert_eq!(
            service("/Applications/Tawny.app/Contents/MacOS/tawny"),
            "com.dioxus-cookie.vault.tawny"
        );
        assert_ne!(service("/opt/Tawny.exe"), service("/opt/keyscribe.exe"));
        assert_eq!(service_of(None), SERVICE);
    }

    /// Launches the app called `service` on a keyring holding `entries`, and
    /// answers with the vault it read.
    fn launch(entries: &RefCell<HashMap<String, String>>, service: &str) -> Option<String> {
        saved_vault(
            service,
            |service| {
                let entry = entries.borrow().get(service).cloned();
                entry.ok_or(keyring::Error::NoEntry)
            },
            |service, json| {
                entries.borrow_mut().insert(service.into(), json.into());
                Ok(())
            },
        )
    }

    #[test]
    fn a_desktop_app_takes_the_shared_vault_over_once() {
        let entries = RefCell::new(HashMap::from([(SERVICE.to_string(), "old".to_string())]));
        assert_eq!(launch(&entries, "one").as_deref(), Some("old"));

        // Its own from now on, whatever another app writes to the shared one.
        entries.borrow_mut().insert(SERVICE.into(), "other".into());
        assert_eq!(launch(&entries, "one").as_deref(), Some("old"));
        assert_eq!(launch(&entries, "two").as_deref(), Some("other"));
    }

    #[test]
    fn a_new_desktop_app_looks_for_the_shared_vault_only_once() {
        let entries = RefCell::default();
        assert_eq!(launch(&entries, "one"), None);
        entries.borrow_mut().insert(SERVICE.into(), "other".into());
        assert_ne!(launch(&entries, "one").as_deref(), Some("other"));
    }

    #[test]
    fn a_locked_keyring_is_left_alone() {
        let locked = || keyring::Error::NoStorageAccess("locked".into());
        let vault = saved_vault("one", |_| Err(locked()), |_, _| panic!("wrote an entry"));
        assert_eq!(vault, None);
    }
}
