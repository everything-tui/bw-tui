//! Stable device identity.
//!
//! The server emails "new device logged in" whenever it sees an unknown device id, so the id must
//! outlive logout, expired sessions and logins without "remember". It is not a secret.

use std::path::{Path, PathBuf};

use crate::paths::write_atomic;

const FILE: &str = "device_id";

/// The id this installation presents to servers when `data_dir` signs in.
///
/// Looks at the profile, then the profile's saved login (written by older versions), then the
/// installation; creates one only when none exists.
pub(crate) fn device_id(data_dir: &Path) -> String {
    let own = data_dir.join(FILE);
    if let Some(id) = read(&own) {
        return id;
    }
    let shared = shared_file(data_dir);
    let id = from_saved_login(data_dir)
        .or_else(|| shared.as_deref().and_then(read))
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    save(&own, &id);
    if let Some(shared) = shared.filter(|p| read(p).is_none()) {
        save(&shared, &id);
    }
    id
}

/// `<root>/device_id` for a `<root>/profiles/<id>` directory.
fn shared_file(data_dir: &Path) -> Option<PathBuf> {
    let profiles = data_dir.parent()?;
    (profiles.file_name()? == "profiles").then(|| profiles.parent().map(|root| root.join(FILE)))?
}

fn read(path: &Path) -> Option<String> {
    let id = std::fs::read_to_string(path).ok()?.trim().to_string();
    (!id.is_empty()).then_some(id)
}

fn from_saved_login(data_dir: &Path) -> Option<String> {
    let json = std::fs::read(data_dir.join("auth.json")).ok()?;
    let auth: serde_json::Value = serde_json::from_slice(&json).ok()?;
    auth["device_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_string)
}

fn save(path: &Path, id: &str) {
    if let Err(e) = write_atomic(path, id.as_bytes()) {
        tracing::warn!(error = %e, "could not save the device id; the next login will look like a new device");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_is_stable_and_shared_by_new_profiles() {
        let root = tempfile::tempdir().unwrap();
        let work = root.path().join("profiles/work");
        let id = device_id(&work);
        assert_eq!(device_id(&work), id);
        assert_eq!(device_id(&root.path().join("profiles/home")), id);
        // A deleted and re-added profile is still the same device.
        std::fs::remove_dir_all(&work).unwrap();
        assert_eq!(device_id(&work), id);
    }

    #[test]
    fn upgrade_keeps_the_id_of_the_saved_login() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("profiles/work");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("auth.json"), r#"{"device_id":"known"}"#).unwrap();
        assert_eq!(device_id(&dir), "known");
        std::fs::remove_file(dir.join("auth.json")).unwrap();
        assert_eq!(device_id(&dir), "known");
    }
}
