//! Tests against a real Vaultwarden (skipped unless `VAULTWARDEN_URL` answers).
//!
//! `MAILPIT_URL` additionally checks the "new device logged in" emails: start Vaultwarden with
//! `SMTP_HOST` pointing at a Mailpit container.

use std::path::Path;

use vault_session::{LoginDraft, LoginResult, NoteDraft, OrgPlacement, Session};

const PASSWORD: &str = "TestPassword123!";

async fn server() -> Option<String> {
    // Never touch the real keychain.
    static STORE: std::sync::Once = std::sync::Once::new();
    STORE.call_once(|| {
        vault_session::set_refresh_token_store_for_tests(Some(std::sync::Arc::new(
            vault_session::MemoryRefreshTokenStore::new(),
        )));
    });
    let url = std::env::var("VAULTWARDEN_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let up = reqwest::get(format!("{url}/alive"))
        .await
        .is_ok_and(|r| r.status().is_success());
    if !up {
        eprintln!("SKIP: Vaultwarden not running at {url}");
    }
    up.then_some(url)
}

fn unique_email() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    format!("live{ms}x{}@example.com", N.fetch_add(1, Ordering::Relaxed))
}

async fn login(url: &str, dir: &Path, email: &str) -> Session {
    let mut s = Session::with_data_dir(url, dir.to_path_buf()).unwrap();
    s.set_allow_plaintext_token(true);
    assert!(matches!(
        s.login(email, PASSWORD, None).await.expect("login"),
        LoginResult::Success
    ));
    s
}

async fn new_account(url: &str, dir: &Path) -> (Session, String) {
    let email = unique_email();
    Session::with_data_dir(url, dir.to_path_buf())
        .unwrap()
        .register(&email, PASSWORD, Some("Live"))
        .await
        .expect("register");
    (login(url, dir, &email).await, email)
}

async fn device_mails(email: &str) -> Option<u64> {
    let base = std::env::var("MAILPIT_URL").ok()?;
    let body = reqwest::get(format!("{base}/api/v1/search?query=to:{email}"))
        .await
        .ok()?
        .text()
        .await
        .ok()?;
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    let n = v["messages"]
        .as_array()?
        .iter()
        .filter(|m| m["Subject"].as_str().is_some_and(|s| s.contains("Device")))
        .count();
    Some(n as u64)
}

/// Signing in again after the saved session was dropped must look like the same device.
#[tokio::test]
async fn relogin_does_not_announce_a_new_device() {
    let Some(url) = server().await else { return };
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, email) = new_account(&url, tmp.path()).await;
    s.logout();
    // "Remember" off: the app wipes the saved auth right after login.
    drop(login(&url, tmp.path(), &email).await);
    Session::clear_persisted_auth(tmp.path());
    drop(login(&url, tmp.path(), &email).await);
    if let Some(n) = device_mails(&email).await {
        assert_eq!(n, 1, "only the very first login is a new device");
    }
}

#[tokio::test]
async fn create_login_in_folder_is_listed_there() {
    let Some(url) = server().await else { return };
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, _) = new_account(&url, tmp.path()).await;
    let folder = s.create_folder("Work").await.unwrap();
    assert!(s.create_folder("Work ").await.is_err(), "name is taken");
    s.rename_folder(&folder, "Work").await.unwrap();
    let id = s
        .create_login(&LoginDraft {
            name: "Site".into(),
            folder_id: Some(folder.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(s.get_item(&id).unwrap().folder_id, Some(folder));
}

#[tokio::test]
async fn organizations_and_collections_can_be_managed() {
    let Some(url) = server().await else { return };
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, _) = new_account(&url, tmp.path()).await;

    let org = s.create_organization("Family", "Shared").await.unwrap();
    let o = s.organization(&org).expect("new organization is synced");
    assert_eq!(o.name, "Family");
    assert!(o.is_owner() && o.is_usable() && o.membership_id.is_some());
    let first = s.collection_choices(&org);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].name, "Shared");
    assert!(s.fingerprint_phrase().is_ok());

    // A collection is there right after creating it, and can take an item.
    let col = s.create_collection(&org, "Streaming").await.unwrap();
    assert_eq!(s.collection(&col).unwrap().name, "Streaming");
    let item = s
        .create_login_in(
            &LoginDraft {
                name: "Netflix".into(),
                password: Some("pw".into()),
                ..Default::default()
            },
            Some(&OrgPlacement::new(org.clone(), vec![col.clone()])),
        )
        .await
        .unwrap();
    assert_eq!(s.get_item(&item).unwrap().collection_ids, vec![col.clone()]);

    s.rename_organization(&org, "Our Family").await.unwrap();
    assert_eq!(s.organization(&org).unwrap().name, "Our Family");

    // Renaming keeps the item in place and the collection usable.
    s.rename_collection(&col, "TV").await.unwrap();
    assert_eq!(s.collection(&col).unwrap().name, "TV");
    assert!(s.can_manage_collection(s.collection(&col).unwrap()));
    assert_eq!(s.get_item(&item).unwrap().collection_ids, vec![col.clone()]);

    // Move the item to the other collection, then delete the first one.
    s.set_item_collections(&item, std::slice::from_ref(&first[0].id))
        .await
        .unwrap();
    s.delete_collection(&col).await.unwrap();
    assert!(s.collection(&col).is_none());
    let i = s.get_item(&item).unwrap();
    assert_eq!(i.password.as_deref(), Some("pw"));
    assert_eq!(i.collection_ids, vec![first[0].id.clone()]);

    assert!(s.create_collection(&org, "  ").await.is_err());
}

#[tokio::test]
async fn editing_a_note_keeps_its_password_prompt() {
    let Some(url) = server().await else { return };
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, _) = new_account(&url, tmp.path()).await;
    let note = NoteDraft {
        name: "n".into(),
        reprompt: true,
        ..Default::default()
    };
    let id = s.create_note(&note).await.unwrap();
    s.update_note(&id, &note).await.unwrap();
    assert!(s.get_item(&id).unwrap().reprompt);
}
