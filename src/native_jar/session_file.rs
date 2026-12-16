//! The session on a macOS desktop app in a file of the app's own
//! (`session-file`), in place of the Keychain.
//!
//! The Keychain lets an app read an item only if it is the app that saved it,
//! and without an Apple Team ID it tells apps apart by each build's own hash.
//! An app signed ad hoc or with a self-signed certificate is then a stranger
//! to its own session after every update, and macOS asks for the user's
//! password before handing it over, at launch, before the window opens.
//!
//! The file is `~/Library/Application Support/<app>/g3-auth-session.json`
//! (`<app>` being the executable's name), readable and writable by the user
//! alone. It is not encrypted: any program the user runs can read it, where
//! the Keychain would let only the app. The trade is for apps that update
//! themselves outside the App Store and have no Team ID to sign with.
//!
//! The first launch without the file carries over a session the Keychain
//! holds (which may ask once), then writes the file whatever the answer, so
//! the Keychain is never asked again.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const FILE: &str = "g3-auth-session.json";

/// `<local data>/<executable's name>/g3-auth-session.json`.
fn path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let app = exe.file_stem()?.to_string_lossy().into_owned();
    Some(dirs::data_local_dir()?.join(app).join(FILE))
}

/// The saved session, or `None` before the first save.
pub(super) fn read() -> Option<String> {
    read_from(&path()?)
}

/// Saves the session, replacing the file whole.
pub(super) fn write(json: &str) -> Result<(), String> {
    write_to(
        &path().ok_or("This system has no local data folder for the session.")?,
        json,
    )
}

fn read_from(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok()
}

/// Writes beside the file and renames over it, so a crash mid-write leaves
/// the old session rather than half of a new one. Owner-only from creation.
fn write_to(path: &Path, json: &str) -> Result<(), String> {
    let folder = path.parent().ok_or("The session file has no folder.")?;
    fs::create_dir_all(folder).map_err(|error| format!("{}: {error}", folder.display()))?;
    let staged = path.with_extension("json.tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&staged)
        .map_err(|error| format!("{}: {error}", staged.display()))?;
    file.write_all(json.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("{}: {error}", staged.display()))?;
    fs::rename(&staged, path).map_err(|error| format!("{}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::{read_from, write_to};

    #[test]
    fn the_session_round_trips_through_an_owner_only_file() {
        let root = std::env::temp_dir().join(format!("g3-auth-session-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let path = root.join("app").join("g3-auth-session.json");
        assert_eq!(read_from(&path), None);
        write_to(&path, r#"{"cookies":[]}"#).unwrap();
        write_to(&path, r#"{"cookies":[1]}"#).unwrap();
        assert_eq!(read_from(&path).as_deref(), Some(r#"{"cookies":[1]}"#));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(!path.with_extension("json.tmp").exists());
        let _ = std::fs::remove_dir_all(root);
    }
}
