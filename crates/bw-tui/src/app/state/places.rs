//! The places items live in: folders, organizations and collections.
//!
//! Creating, renaming and deleting them, choosing which collections an item is in, and making
//! sure anything just created is on screen and selected.

use vault_session::{CollectionChoice, ItemDraft, OrgPlacement};

use super::*;
use crate::models::{CollectionView, OrgView};

/// Name of the collection every new organization starts with.
const FIRST_COLLECTION: &str = "Default collection";

/// What a [`Overlay::NameForm`] creates or renames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameTarget {
    NewFolder,
    RenameFolder(String),
    /// `orgs[selected]` is the organization the collection goes into.
    NewCollection {
        orgs: Vec<OrgView>,
        selected: usize,
    },
    RenameCollection(String),
    NewOrganization,
    RenameOrganization(String),
}

impl NameTarget {
    pub fn title(&self) -> &'static str {
        match self {
            Self::NewFolder => "New folder",
            Self::RenameFolder(_) => "Rename folder",
            Self::NewCollection { .. } => "New collection",
            Self::RenameCollection(_) => "Rename collection",
            Self::NewOrganization => "New organization",
            Self::RenameOrganization(_) => "Rename organization",
        }
    }
}

impl App {
    // ── Sidebar ─────────────────────────────────────────────────────────────

    /// Copy organizations and collections from the session, sorted by name.
    pub(super) fn load_places(&mut self) {
        let Some(session) = self.session.as_ref() else {
            return;
        };
        self.organizations = session
            .organizations()
            .iter()
            .map(|o| OrgView {
                id: o.id.clone(),
                name: o.name.clone(),
                can_create_collections: o.can_create_collections(),
                is_owner: o.is_owner(),
            })
            .collect();
        self.collections = session
            .collections()
            .iter()
            .map(|c| {
                let any = c
                    .organization_id
                    .as_deref()
                    .and_then(|id| session.organization(id))
                    .is_some_and(|o| o.can_edit_any_collection());
                CollectionView {
                    id: c.id.clone(),
                    name: c.name.clone(),
                    organization_id: c.organization_id.clone().unwrap_or_default(),
                    view_only: c.read_only && !any,
                    can_manage: session.can_manage_collection(c),
                }
            })
            .collect();
        self.sort_places();
    }

    pub(super) fn load_mock_places(&mut self) {
        let groups = crate::mock::sample_share_targets();
        self.organizations = groups
            .iter()
            .map(|g| OrgView {
                id: g.organization_id.clone(),
                name: g.organization_name.clone(),
                can_create_collections: true,
                is_owner: true,
            })
            .collect();
        self.collections = groups
            .into_iter()
            .flat_map(|g| g.collections)
            .map(|c| CollectionView {
                id: c.id,
                name: c.name,
                organization_id: c.organization_id,
                view_only: false,
                can_manage: true,
            })
            .collect();
        self.sort_places();
    }

    /// Organizations with the collections items can be added to.
    pub(super) fn share_groups(&self) -> Vec<OrgCollectionGroup> {
        if !self.using_mock {
            return self
                .session
                .as_ref()
                .map(|s| s.share_targets())
                .unwrap_or_default();
        }
        self.organizations
            .iter()
            .map(|o| OrgCollectionGroup {
                organization_id: o.id.clone(),
                organization_name: o.name.clone(),
                collections: self.collection_choices(&o.id, &[]),
            })
            .collect()
    }

    /// Collections of an organization, with those in `selected` ticked.
    fn collection_choices(&self, org_id: &str, selected: &[String]) -> Vec<CollectionChoice> {
        self.collections
            .iter()
            .filter(|c| c.organization_id == org_id)
            .map(|c| CollectionChoice {
                id: c.id.clone(),
                name: c.name.clone(),
                organization_id: org_id.to_string(),
                organization_name: self.organization_name(org_id).unwrap_or_default().into(),
                read_only: c.view_only,
                hide_passwords: false,
                selected: selected.contains(&c.id),
            })
            .collect()
    }

    fn sort_places(&mut self) {
        self.organizations
            .sort_by_cached_key(|o| (o.name.to_lowercase(), o.id.clone()));
        self.collections
            .sort_by_cached_key(|c| (c.name.to_lowercase(), c.id.clone()));
    }

    /// Every organization followed by its collections. Empty ones are listed too: a collection
    /// that only appears once it has items looks like it was never created.
    pub(super) fn place_entries(&self) -> Vec<SidebarEntry> {
        let count = |kind: &FilterKind| self.items.iter().filter(|i| kind.matches(i)).count();
        let mut entries = Vec::new();
        for org in &self.organizations {
            let kind = FilterKind::Organization(org.id.clone());
            entries.push(SidebarEntry {
                label: org.name.clone(),
                count: count(&kind),
                kind,
            });
            for col in self
                .collections
                .iter()
                .filter(|c| c.organization_id == org.id)
            {
                let kind = FilterKind::Collection(col.id.clone());
                let note = if col.view_only { " (view only)" } else { "" };
                entries.push(SidebarEntry {
                    label: format!("  {}{note}", col.name),
                    count: count(&kind),
                    kind,
                });
            }
        }
        entries
    }

    pub fn organization_name(&self, id: &str) -> Option<&str> {
        self.organizations
            .iter()
            .find(|o| o.id == id)
            .map(|o| o.name.as_str())
    }

    fn collection(&self, id: &str) -> Option<&CollectionView> {
        self.collections.iter().find(|c| c.id == id)
    }

    /// Names of the collections an item is in, sorted.
    pub fn collection_names(&self, item: &DecryptedItem) -> Vec<&str> {
        self.collections
            .iter()
            .filter(|c| item.collection_ids.contains(&c.id))
            .map(|c| c.name.as_str())
            .collect()
    }

    /// Where an item lives, e.g. `My vault / Work` or `Family / Streaming`.
    pub fn item_place(&self, item: &DecryptedItem) -> String {
        match item.organization_id.as_deref() {
            Some(org) => {
                let org = self.organization_name(org).unwrap_or("Organization");
                match self.collection_names(item).as_slice() {
                    [] => org.to_string(),
                    names => format!("{org} / {}", names.join(", ")),
                }
            }
            None => match self.folder_name_for_item(item.folder_id.as_deref()) {
                Some(folder) => format!("My vault / {folder}"),
                None => "My vault".into(),
            },
        }
    }

    /// Select a sidebar row without moving the focus to another pane.
    fn select_filter(&mut self, kind: &FilterKind) {
        if let Some(idx) = self.sidebar.iter().position(|e| &e.kind == kind) {
            if idx != self.selected_sidebar {
                self.selected_sidebar = idx;
                self.selected_item = 0;
            }
            self.recompute_visible();
            self.refresh_detail_attachments();
        }
    }

    fn select_item(&mut self, id: &str) -> bool {
        let row = self.visible.iter().position(|&i| self.items[i].id == id);
        if let Some(row) = row {
            self.selected_item = row;
            self.refresh_detail_attachments();
        }
        row.is_some()
    }

    /// Put an item on screen and select it, leaving the current search or view only if they
    /// hide it.
    pub(super) fn reveal_item(&mut self, id: &str) {
        if !self.select_item(id) {
            if !self.search_query.is_empty() {
                self.clear_search();
            }
            if !self.select_item(id) {
                let Some(item) = self.items.iter().find(|i| i.id == id) else {
                    return;
                };
                let home = match (item.collection_ids.first(), &item.folder_id) {
                    (Some(col), _) => FilterKind::Collection(col.clone()),
                    (None, Some(folder)) => FilterKind::Folder(folder.clone()),
                    (None, None) => FilterKind::All,
                };
                self.select_filter(&home);
                if !self.select_item(id) {
                    self.select_filter(&FilterKind::All);
                    self.select_item(id);
                }
            }
        }
        self.focus = FocusPane::Items;
    }

    // ── Saving items ────────────────────────────────────────────────────────

    /// Create or update an item on the server, then show it.
    pub(super) async fn store_item(
        &mut self,
        editing_id: Option<String>,
        draft: ItemDraft,
        placement: Option<OrgPlacement>,
    ) {
        if self.session_is_offline() {
            self.set_status("Offline — save requires network");
            return;
        }
        let Some(session) = self.session.as_mut() else {
            self.set_status("Not logged in");
            return;
        };
        self.busy = true;
        let result = match &editing_id {
            Some(id) => session
                .update_item(id, &draft, None)
                .await
                .map(|()| id.clone()),
            None => session.create_item(&draft, &[], placement.as_ref()).await,
        };
        match result {
            Ok(id) => {
                self.reload_from_session();
                self.close_overlay();
                self.item_saved(&id, editing_id.is_none());
            }
            Err(e) => self.set_status(format!("Save failed: {e}")),
        }
        self.busy = false;
    }

    /// Refresh the lists after a save in demo mode.
    pub(super) fn mock_item_saved(&mut self, id: &str, created: bool) {
        self.folders = with_folder_counts(self.folders.clone(), &self.items);
        self.rebuild_sidebar();
        self.recompute_visible();
        self.close_overlay();
        self.item_saved(id, created);
    }

    fn item_saved(&mut self, id: &str, created: bool) {
        if created {
            self.reveal_item(id);
        } else {
            self.select_item(id);
        }
        if let Some(item) = self.items.iter().find(|i| i.id == id) {
            let status = if created {
                format!("Created \"{}\" in {}", item.name, self.item_place(item))
            } else {
                format!("Saved \"{}\"", item.name)
            };
            self.set_status(status);
        }
        self.touch();
    }

    // ── Create / rename ─────────────────────────────────────────────────────

    fn open_name_form(&mut self, target: NameTarget, name: String) {
        self.overlay = Overlay::NameForm { target, name };
        self.touch();
    }

    pub fn open_folder_form(&mut self) {
        self.open_name_form(NameTarget::NewFolder, String::new());
    }

    pub fn open_new_organization(&mut self) {
        self.open_name_form(NameTarget::NewOrganization, String::new());
    }

    /// New collection, by default in the organization selected in the sidebar.
    pub fn open_new_collection(&mut self) {
        let orgs: Vec<OrgView> = self
            .organizations
            .iter()
            .filter(|o| o.can_create_collections)
            .cloned()
            .collect();
        if orgs.is_empty() {
            self.set_status(if self.organizations.is_empty() {
                "Collections belong to an organization — create one first (New organization)"
            } else {
                "Your role does not allow you to create collections"
            });
            return;
        }
        let current = self.current_org();
        let selected = match &current {
            Some(id) => match orgs.iter().position(|o| o.id == *id) {
                Some(i) => i,
                None => {
                    self.set_status(
                        "Your role does not allow you to create collections in this organization",
                    );
                    return;
                }
            },
            None => 0,
        };
        self.open_name_form(NameTarget::NewCollection { orgs, selected }, String::new());
    }

    /// Organization of the selected sidebar row, if it is one or belongs to one.
    fn current_org(&self) -> Option<String> {
        match self.current_filter() {
            FilterKind::Organization(id) => Some(id),
            FilterKind::Collection(id) => self.collection(&id).map(|c| c.organization_id.clone()),
            _ => None,
        }
    }

    /// `New` in the sidebar: a collection on an organization or collection row, else a folder.
    pub fn open_new_place(&mut self) {
        if self.current_org().is_some() {
            self.open_new_collection();
        } else {
            self.open_folder_form();
        }
    }

    /// `Edit` in the sidebar: rename the selected folder, collection or organization.
    pub fn open_rename_place(&mut self) {
        let (target, name) = match self.current_filter() {
            FilterKind::Folder(id) => {
                let name = self.folder_name(&id);
                (NameTarget::RenameFolder(id), name)
            }
            FilterKind::Collection(id) => match self.collection(&id) {
                Some(c) if c.can_manage => {
                    let name = c.name.clone();
                    (NameTarget::RenameCollection(id), name)
                }
                _ => {
                    self.set_status("Your role does not allow you to rename this collection");
                    return;
                }
            },
            FilterKind::Organization(id) => match self.organizations.iter().find(|o| o.id == id) {
                Some(o) if o.is_owner => {
                    let name = o.name.clone();
                    (NameTarget::RenameOrganization(id), name)
                }
                _ => {
                    self.set_status("Only owners can rename an organization");
                    return;
                }
            },
            _ => {
                self.set_status("Select a folder, collection or organization to rename");
                return;
            }
        };
        self.open_name_form(target, name);
    }

    fn folder_name(&self, id: &str) -> String {
        self.folder_name_for_item(Some(id)).unwrap_or_default()
    }

    pub async fn save_name_form(&mut self) {
        let Overlay::NameForm { target, name } = &self.overlay else {
            return;
        };
        let (target, name) = (target.clone(), name.trim().to_string());
        if name.is_empty() {
            self.set_status("Enter a name");
            return;
        }
        if !self.using_mock && self.session_is_offline() {
            self.set_status("Offline — save requires network");
            return;
        }
        self.busy = true;
        let result = if self.using_mock {
            Ok(self.save_name_mock(&target, &name))
        } else {
            self.save_name_online(&target, &name).await
        };
        self.busy = false;
        match result {
            Ok(kind) => {
                self.close_overlay();
                self.select_filter(&kind);
                self.set_status(match target {
                    NameTarget::NewFolder => format!("Folder \"{name}\" created"),
                    NameTarget::NewCollection { orgs, selected } => {
                        format!("Collection \"{name}\" created in {}", orgs[selected].name)
                    }
                    NameTarget::NewOrganization => {
                        format!("Organization \"{name}\" created with \"{FIRST_COLLECTION}\"")
                    }
                    NameTarget::RenameFolder(_)
                    | NameTarget::RenameCollection(_)
                    | NameTarget::RenameOrganization(_) => format!("Renamed to \"{name}\""),
                });
                self.touch();
            }
            Err(e) => self.set_status(format!("Save failed: {e}")),
        }
    }

    async fn save_name_online(
        &mut self,
        target: &NameTarget,
        name: &str,
    ) -> Result<FilterKind, SessionError> {
        let session = self.session.as_mut().ok_or(SessionError::NotLoggedIn)?;
        let kind = match target {
            NameTarget::NewFolder => FilterKind::Folder(session.create_folder(name).await?),
            NameTarget::RenameFolder(id) => {
                session.rename_folder(id, name).await?;
                FilterKind::Folder(id.clone())
            }
            NameTarget::NewCollection { orgs, selected } => {
                FilterKind::Collection(session.create_collection(&orgs[*selected].id, name).await?)
            }
            NameTarget::RenameCollection(id) => {
                session.rename_collection(id, name).await?;
                FilterKind::Collection(id.clone())
            }
            NameTarget::NewOrganization => {
                FilterKind::Organization(session.create_organization(name, FIRST_COLLECTION).await?)
            }
            NameTarget::RenameOrganization(id) => {
                session.rename_organization(id, name).await?;
                FilterKind::Organization(id.clone())
            }
        };
        self.reload_from_session();
        Ok(kind)
    }

    fn save_name_mock(&mut self, target: &NameTarget, name: &str) -> FilterKind {
        let n = self.folders.len() + self.collections.len() + self.organizations.len() + 1;
        let collection = |id: String, name: &str, org: &str| CollectionView {
            id,
            name: name.to_string(),
            organization_id: org.to_string(),
            view_only: false,
            can_manage: true,
        };
        let kind = match target {
            NameTarget::NewFolder => {
                let id = format!("folder-{n}");
                self.folders.push(FolderView {
                    id: Some(id.clone()),
                    name: name.to_string(),
                    count: 0,
                });
                FilterKind::Folder(id)
            }
            NameTarget::RenameFolder(id) => {
                for f in &mut self.folders {
                    if f.id.as_ref() == Some(id) {
                        f.name = name.to_string();
                    }
                }
                FilterKind::Folder(id.clone())
            }
            NameTarget::NewCollection { orgs, selected } => {
                let id = format!("collection-{n}");
                self.collections
                    .push(collection(id.clone(), name, &orgs[*selected].id));
                FilterKind::Collection(id)
            }
            NameTarget::RenameCollection(id) => {
                for c in &mut self.collections {
                    if c.id == *id {
                        c.name = name.to_string();
                    }
                }
                FilterKind::Collection(id.clone())
            }
            NameTarget::NewOrganization => {
                let id = format!("organization-{n}");
                self.organizations.push(OrgView {
                    id: id.clone(),
                    name: name.to_string(),
                    can_create_collections: true,
                    is_owner: true,
                });
                self.collections
                    .push(collection(format!("collection-{n}"), FIRST_COLLECTION, &id));
                FilterKind::Organization(id)
            }
            NameTarget::RenameOrganization(id) => {
                for o in &mut self.organizations {
                    if o.id == *id {
                        o.name = name.to_string();
                    }
                }
                FilterKind::Organization(id.clone())
            }
        };
        self.sort_places();
        self.rebuild_sidebar();
        self.recompute_visible();
        kind
    }

    // ── Delete ──────────────────────────────────────────────────────────────

    /// `Delete` in the sidebar: ask before deleting the selected folder or collection.
    pub fn open_delete_place(&mut self) {
        let target = match self.current_filter() {
            FilterKind::Folder(id) => DeleteTarget::Folder {
                name: self.folder_name(&id),
                id,
            },
            FilterKind::Collection(id) => match self.collection(&id) {
                Some(c) if c.can_manage => DeleteTarget::Collection {
                    name: c.name.clone(),
                    id,
                },
                _ => {
                    self.set_status("Your role does not allow you to delete this collection");
                    return;
                }
            },
            FilterKind::Organization(_) => {
                self.set_status("Organizations can only be deleted in the web vault");
                return;
            }
            _ => {
                self.set_status("Select a folder or collection to delete");
                return;
            }
        };
        self.overlay = Overlay::ConfirmDelete { target };
        self.touch();
    }

    pub(super) async fn delete_collection(&mut self, id: &str) {
        if self.using_mock {
            self.collections.retain(|c| c.id != id);
            for item in &mut self.items {
                item.collection_ids.retain(|c| c != id);
            }
            self.rebuild_sidebar();
            self.recompute_visible();
        } else {
            let Some(session) = self.session.as_mut() else {
                return;
            };
            self.busy = true;
            let result = session.delete_collection(id).await;
            self.busy = false;
            if let Err(e) = result {
                self.set_status(format!("Collection delete failed: {e}"));
                return;
            }
            self.reload_from_session();
        }
        self.close_overlay();
        self.set_status("Collection deleted — its items stay in the organization");
        self.touch();
    }

    /// Show freshly shared items in their new home.
    pub(super) fn items_shared(&mut self, ids: &[String]) {
        let Some(first) = ids.first() else { return };
        self.reveal_item(first);
        if let Some(item) = self.items.iter().find(|i| i.id == *first) {
            let what = match ids.len() {
                1 => format!("\"{}\"", item.name),
                n => format!("{n} items"),
            };
            let status = format!("Shared {what} to {}", self.item_place(item));
            self.set_status(status);
        }
        self.touch();
    }

    // ── Collections of one item ─────────────────────────────────────────────

    /// Let the user choose the collections of an organization item.
    pub(super) fn open_item_collections(&mut self, item: &DecryptedItem) {
        let org_id = item.organization_id.as_deref().unwrap_or_default();
        let choices = self.collection_choices(org_id, &item.collection_ids);
        if choices.is_empty() {
            self.set_status("This organization has no collections yet — create one first");
            return;
        }
        self.overlay = Overlay::ItemCollections {
            item_id: item.id.clone(),
            item_name: item.name.clone(),
            choices,
            cursor: 0,
        };
        self.touch();
    }

    pub async fn save_item_collections(&mut self) {
        let Overlay::ItemCollections {
            item_id, choices, ..
        } = &self.overlay
        else {
            return;
        };
        let id = item_id.clone();
        let chosen: Vec<String> = choices
            .iter()
            .filter(|c| c.selected)
            .map(|c| c.id.clone())
            .collect();
        if chosen.is_empty() {
            self.set_status("Keep at least one collection (Space toggles)");
            return;
        }
        if self.using_mock {
            for item in self.items.iter_mut().filter(|i| i.id == id) {
                item.collection_ids = chosen.clone();
            }
            self.rebuild_sidebar();
            self.recompute_visible();
        } else {
            let Some(session) = self.session.as_mut() else {
                return;
            };
            self.busy = true;
            let result = session.set_item_collections(&id, &chosen).await;
            self.busy = false;
            if let Err(e) = result {
                self.set_status(format!("Save failed: {e}"));
                return;
            }
            self.reload_from_session();
        }
        self.close_overlay();
        self.reveal_item(&id);
        if let Some(item) = self.items.iter().find(|i| i.id == id) {
            let status = format!("\"{}\" is now in {}", item.name, self.item_place(item));
            self.set_status(status);
        }
        self.touch();
    }
}
