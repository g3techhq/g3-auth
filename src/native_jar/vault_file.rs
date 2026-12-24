//! The session vault in an encrypted file, where a debug build has no secure
//! storage (the iOS Simulator, an Android emulator without a Keystore).
//!
//! AES-256-GCM with a key derived from the app's data folder: it keeps the
//! cookie from casual reading, not from anyone with the device's files.
//! **Debug builds only**; a release build never reads or writes it.
//!
//! The folder, file and key derivation are dioxus-cookie's (see `mod.rs`).

use std::fs;
use std::path::PathBuf;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use sha2::{Digest, Sha256};

/// Only debug builds use the file.
const ALLOWED: bool = cfg!(debug_assertions);

fn key() -> Option<[u8; 32]> {
    let data = dirs::data_local_dir()?;
    // Every install moves an iOS app to a new container folder, so only the part inside it counts.
    #[cfg(target_os = "ios")]
    let data = data.strip_prefix(dirs::home_dir()?).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(b"dioxus-cookie-vault-v2");
    hasher.update(data.to_string_lossy().as_bytes());
    Some(hasher.finalize().into())
}

fn folder() -> Option<PathBuf> {
    #[cfg(target_os = "ios")]
    return dirs::home_dir().map(|home| home.join("Documents").join(".dioxus_cookie_vault"));
    #[cfg(target_os = "android")]
    return dirs::data_local_dir().map(|data| data.join(".dioxus_cookie_vault"));
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    return dirs::data_local_dir().map(|data| data.join("dioxus-cookie").join("cookies"));
}

fn encrypt(plaintext: &str) -> Option<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(&key()?).ok()?;
    let nonce: [u8; 12] = rand::random();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes())
        .ok()?;
    let mut sealed = nonce.to_vec();
    sealed.extend(ciphertext);
    Some(sealed)
}

fn decrypt(sealed: &[u8]) -> Option<String> {
    // A 12-byte nonce and a 16-byte tag at least.
    if sealed.len() < 28 {
        return None;
    }
    let cipher = Aes256Gcm::new_from_slice(&key()?).ok()?;
    let (nonce, ciphertext) = sealed.split_at(12);
    let plaintext = cipher.decrypt(Nonce::from_slice(nonce), ciphertext).ok()?;
    String::from_utf8(plaintext).ok()
}

/// Writes the vault; `false` when it could not (or a release build).
pub(super) fn write(json: &str, file: &str) -> bool {
    if !ALLOWED {
        return false;
    }
    let Some(folder) = folder() else {
        return false;
    };
    if fs::create_dir_all(&folder).is_err() {
        return false;
    }
    encrypt(json).is_some_and(|sealed| fs::write(folder.join(file), sealed).is_ok())
}

/// The vault, if a readable one was written (never in a release build).
pub(super) fn read(file: &str) -> Option<String> {
    if !ALLOWED {
        return None;
    }
    decrypt(&fs::read(folder()?.join(file)).ok()?)
}
