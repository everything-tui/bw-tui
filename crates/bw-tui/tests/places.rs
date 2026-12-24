//! Folders, collections and organizations in demo mode: whatever is created shows up.

use bw_tui::app::{App, FocusPane, NewItemDest, Overlay, Screen};
use bw_tui::events::handle_event;
use bw_tui::models::FilterKind;
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};

async fn press(app: &mut App, code: KeyCode) {
    let mods = match code {
        KeyCode::Char(c) if c.is_ascii_uppercase() => KeyModifiers::SHIFT,
        _ => KeyModifiers::NONE,
    };
    handle_event(app, Event::Key(KeyEvent::new(code, mods)), true, true).await;
}

async fn type_text(app: &mut App, text: &str) {
    for c in text.chars() {
        press(app, KeyCode::Char(c)).await;
    }
}

async fn mock_vault() -> App {
    let mut app = App::new(None, Some("http://127.0.0.1:8080".into()), None, true).unwrap();
    type_text(&mut app, "a@b.c").await;
    press(&mut app, KeyCode::Tab).await;
    type_text(&mut app, "password").await;
    press(&mut app, KeyCode::Enter).await;
    app.run_pending().await;
    assert_eq!(app.screen, Screen::Vault);
    app.focus = FocusPane::Items;
    app
}

fn select(app: &mut App, label: &str) {
    app.selected_sidebar = app
        .sidebar
        .iter()
        .position(|e| e.label.trim() == label)
        .unwrap_or_else(|| panic!("{label} is not in the sidebar"));
    app.recompute_visible();
}

fn selected_label(app: &App) -> &str {
    app.sidebar[app.selected_sidebar].label.trim()
}

#[tokio::test]
async fn empty_collections_are_listed_under_their_organization() {
    let app = mock_vault().await;
    let labels: Vec<_> = app.sidebar.iter().map(|e| e.label.as_str()).collect();
    let org = labels
        .iter()
        .position(|l| *l == "Demo Organization")
        .unwrap();
    assert_eq!(labels[org + 1..org + 3], ["  Shared", "  Team logins"]);
}

#[tokio::test]
async fn new_collection_is_selected_and_takes_new_items() {
    let mut app = mock_vault().await;
    select(&mut app, "Demo Organization");
    app.focus = FocusPane::Folders;
    press(&mut app, KeyCode::Char('n')).await;
    type_text(&mut app, "Streaming").await;
    press(&mut app, KeyCode::Enter).await;
    assert!(matches!(app.overlay, Overlay::None), "{}", app.status);
    assert_eq!(selected_label(&app), "Streaming");

    app.focus = FocusPane::Items;
    press(&mut app, KeyCode::Char('n')).await;
    press(&mut app, KeyCode::Enter).await;
    assert!(matches!(app.new_item_dest, NewItemDest::Collection { .. }));
    type_text(&mut app, "Netflix").await;
    app.save_item_form().await;
    assert_eq!(app.selected_decrypted().unwrap().name, "Netflix");
    assert_eq!(
        app.status,
        "Created \"Netflix\" in Demo Organization / Streaming"
    );
}

#[tokio::test]
async fn new_item_is_shown_even_when_the_view_would_hide_it() {
    let mut app = mock_vault().await;
    select(&mut app, "Cards");
    app.search_query = "zzz".into();
    app.recompute_visible();
    app.new_item_dest = NewItemDest::Personal { folder_id: None };
    app.open_new_login();
    type_text(&mut app, "Fresh").await;
    app.save_item_form().await;
    assert!(app.search_query.is_empty());
    assert_eq!(app.selected_decrypted().unwrap().name, "Fresh");
}

#[tokio::test]
async fn new_folder_does_not_switch_to_another_view() {
    let mut app = mock_vault().await;
    select(&mut app, "Trash");
    app.open_folder_form();
    type_text(&mut app, "AAA").await;
    press(&mut app, KeyCode::Enter).await;
    assert_eq!(selected_label(&app), "AAA");
    // Rows shift when a folder disappears again; the view must not.
    select(&mut app, "Trash");
    app.folders.retain(|f| f.name != "AAA");
    app.rebuild_sidebar();
    assert_eq!(app.current_filter(), FilterKind::Trash);
}

#[tokio::test]
async fn editing_keeps_folder_and_favorite() {
    let mut app = mock_vault().await;
    let item = app
        .items
        .iter()
        .find(|i| i.folder_id.is_some() && !i.deleted && i.username.is_some())
        .unwrap()
        .clone();
    select(&mut app, "All items");
    app.selected_item = app
        .visible
        .iter()
        .position(|&i| app.items[i].id == item.id)
        .unwrap();
    app.open_edit_item();
    app.save_item_form().await;
    let after = app.items.iter().find(|i| i.id == item.id).unwrap();
    assert_eq!(after.folder_id, item.folder_id);
    assert_eq!(after.favorite, item.favorite);
}

#[tokio::test]
async fn collections_can_be_renamed_and_deleted() {
    let mut app = mock_vault().await;
    select(&mut app, "Shared");
    app.focus = FocusPane::Folders;
    press(&mut app, KeyCode::Char('e')).await;
    type_text(&mut app, "!").await;
    press(&mut app, KeyCode::Enter).await;
    assert_eq!(selected_label(&app), "Shared!");
    press(&mut app, KeyCode::Char('d')).await;
    press(&mut app, KeyCode::Char('y')).await;
    assert!(app.sidebar.iter().all(|e| e.label.trim() != "Shared!"));
}

#[tokio::test]
async fn shared_item_can_change_its_collections() {
    let mut app = mock_vault().await;
    select(&mut app, "My vault");
    let id = app.selected_id().unwrap();
    press(&mut app, KeyCode::Char('O')).await;
    // One organization: the collections come right away.
    press(&mut app, KeyCode::Char(' ')).await;
    press(&mut app, KeyCode::Enter).await;
    assert_eq!(selected_label(&app), "Shared", "{}", app.status);
    assert_eq!(app.selected_id().as_deref(), Some(id.as_str()));

    press(&mut app, KeyCode::Char('O')).await;
    assert!(matches!(app.overlay, Overlay::ItemCollections { .. }));
    press(&mut app, KeyCode::Char(' ')).await;
    press(&mut app, KeyCode::Enter).await;
    assert!(
        matches!(app.overlay, Overlay::ItemCollections { .. }),
        "needs one"
    );
    press(&mut app, KeyCode::Char('j')).await;
    press(&mut app, KeyCode::Char(' ')).await;
    press(&mut app, KeyCode::Enter).await;
    assert_eq!(selected_label(&app), "Team logins", "{}", app.status);
}

#[tokio::test]
async fn new_organization_comes_with_a_collection() {
    let mut app = mock_vault().await;
    app.open_new_organization();
    type_text(&mut app, "Family").await;
    press(&mut app, KeyCode::Enter).await;
    assert_eq!(selected_label(&app), "Family");
    assert_eq!(
        app.sidebar[app.selected_sidebar + 1].label.trim(),
        "Default collection"
    );
}
