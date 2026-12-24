//! Transport-agnostic vault operations expressed as `method + JSON params -> JSON`.
//!
//! The same dispatcher backs the unlock daemon ([`crate::agent`]), the REST server
//! ([`crate::serve`]) and the one-shot CLI commands, so every front-end shares one
//! implementation. Item JSON follows the official `bw` CLI shape where practical
//! (`object`, `type`, `login.uris[].match`, `fields[]`, ...).

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde_json::{json, Map, Value};
use vault_session::{
    item_matches_uri_decrypted, CardDraft, DecryptedCollection, DecryptedField, DecryptedFieldType,
    DecryptedFolder, DecryptedItem, DecryptedOrganization, DecryptedUri, IdentityDraft, ItemDraft,
    ItemType, LoginDraft, NoteDraft, OrgPlacement, Session, SessionStatus, SshKeyDraft,
};

use crate::cli::{generate_value, GenerateOpts};

fn opt_str(v: &Value, pointer: &str) -> Option<String> {
    v.pointer(pointer)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

fn p_str(params: &Value, key: &str) -> Option<String> {
    match params.get(key) {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => Some(b.to_string()),
        _ => None,
    }
}

fn p_bool(params: &Value, key: &str) -> bool {
    match params.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => !matches!(s.as_str(), "" | "0" | "false" | "no"),
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

fn p_req(params: &Value, key: &str) -> Result<String> {
    p_str(params, key).ok_or_else(|| anyhow!("missing parameter `{key}`"))
}

// ---------------------------------------------------------------------------
// JSON shapes
// ---------------------------------------------------------------------------

/// Decrypted item in `bw` JSON format.
pub fn item_json(i: &DecryptedItem) -> Value {
    let mut o = Map::new();
    o.insert("object".into(), "item".into());
    o.insert("id".into(), i.id.clone().into());
    o.insert("organizationId".into(), json!(i.organization_id));
    o.insert("folderId".into(), json!(i.folder_id));
    o.insert("type".into(), json!(i.item_type.as_u8().unwrap_or(0)));
    o.insert("reprompt".into(), json!(u8::from(i.reprompt)));
    o.insert("name".into(), i.name.clone().into());
    o.insert("notes".into(), json!(i.notes));
    o.insert("favorite".into(), i.favorite.into());
    o.insert("collectionIds".into(), json!(i.collection_ids));
    o.insert("revisionDate".into(), json!(i.revision_date));
    o.insert("creationDate".into(), json!(i.creation_date));
    o.insert(
        "deletedDate".into(),
        if i.deleted {
            json!(i.revision_date)
        } else {
            Value::Null
        },
    );
    if !i.custom_fields.is_empty() {
        let fields: Vec<Value> = i
            .custom_fields
            .iter()
            .map(|f| {
                json!({
                    "name": f.name,
                    "value": f.value,
                    "type": f.field_type.as_u8(),
                    "linkedId": f.linked_id,
                })
            })
            .collect();
        o.insert("fields".into(), Value::Array(fields));
    }
    match i.item_type {
        ItemType::Login => {
            let uris: Vec<Value> = i
                .uris
                .iter()
                .map(|u| json!({ "match": u.match_type, "uri": u.uri }))
                .collect();
            o.insert(
                "login".into(),
                json!({
                    "username": i.username,
                    "password": i.password,
                    "totp": i.totp,
                    "uris": uris,
                    "passwordRevisionDate": i.password_revision_date,
                }),
            );
        }
        ItemType::SecureNote => {
            o.insert("secureNote".into(), json!({ "type": 0 }));
        }
        ItemType::Card => {
            o.insert(
                "card".into(),
                json!({
                    "cardholderName": i.cardholder_name,
                    "brand": i.card_brand,
                    "number": i.card_number,
                    "expMonth": i.card_exp_month,
                    "expYear": i.card_exp_year,
                    "code": i.card_code,
                }),
            );
        }
        ItemType::Identity => {
            o.insert(
                "identity".into(),
                json!({
                    "title": i.identity_title,
                    "firstName": i.identity_first_name,
                    "middleName": i.identity_middle_name,
                    "lastName": i.identity_last_name,
                    "address1": i.identity_address1,
                    "address2": i.identity_address2,
                    "address3": i.identity_address3,
                    "city": i.identity_city,
                    "state": i.identity_state,
                    "postalCode": i.identity_postal_code,
                    "country": i.identity_country,
                    "company": i.identity_company,
                    "email": i.identity_email,
                    "phone": i.identity_phone,
                    "ssn": i.identity_ssn,
                    "username": i.identity_username,
                    "passportNumber": i.identity_passport_number,
                    "licenseNumber": i.identity_license_number,
                }),
            );
        }
        ItemType::SshKey => {
            o.insert(
                "sshKey".into(),
                json!({
                    "privateKey": i.ssh_private_key,
                    "publicKey": i.ssh_public_key,
                    "keyFingerprint": i.ssh_fingerprint,
                }),
            );
        }
        ItemType::Unknown => {}
    }
    Value::Object(o)
}

pub fn folder_json(id: &str, name: &str) -> Value {
    json!({ "object": "folder", "id": id, "name": name })
}

fn send_json(s: &vault_session::DecryptedSend) -> Value {
    json!({
        "object": "send",
        "id": s.id,
        "accessId": s.access_id,
        "name": s.name,
        "notes": s.notes,
        "type": s.send_type,
        "text": s.text.as_ref().map(|t| json!({ "text": t })),
        "disabled": s.disabled,
        "deletionDate": s.deletion_date,
    })
}

/// Recursively merge `patch` into `base` (objects merge, everything else replaces).
pub fn deep_merge(base: &mut Value, patch: &Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                match b.get_mut(k) {
                    Some(existing) if existing.is_object() && v.is_object() => {
                        deep_merge(existing, v)
                    }
                    _ => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (b, p) => *b = p.clone(),
    }
}

/// Parse `bw`-style item input: raw JSON, or base64 (standard / url-safe) encoded JSON.
pub fn parse_item_input(raw: &str) -> Result<Value> {
    let raw = raw.trim();
    if raw.starts_with('{') {
        return serde_json::from_str(raw).context("invalid item JSON");
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(raw))
        .context("input is neither JSON nor base64 (see `encode`)")?;
    serde_json::from_slice(&bytes).context("decoded input is not valid JSON")
}

// ---------------------------------------------------------------------------
// Lookups
// ---------------------------------------------------------------------------

pub fn resolve_item<'a>(session: &'a Session, query: &str) -> Result<&'a DecryptedItem> {
    if let Some(exact) = session.items().iter().find(|i| i.id == query) {
        return Ok(exact);
    }
    let q = query.to_lowercase();
    let live: Vec<_> = session.items().iter().filter(|i| !i.deleted).collect();
    let exact: Vec<_> = live
        .iter()
        .copied()
        .filter(|i| i.name.eq_ignore_ascii_case(query))
        .collect();
    let matches = if exact.len() == 1 {
        exact
    } else {
        live.into_iter()
            .filter(|i| i.name.to_lowercase().contains(&q))
            .collect()
    };
    match matches.as_slice() {
        [] => bail!("item not found: {query}"),
        [one] => Ok(*one),
        many => {
            let names: Vec<_> = many
                .iter()
                .map(|i| format!("{} ({})", i.name, i.id))
                .collect();
            bail!(
                "ambiguous match for `{query}` — candidates:\n  {}",
                names.join("\n  ")
            );
        }
    }
}

/// The one entry whose id or (case-insensitive) name is `query`.
fn pick<'a, T>(
    what: &str,
    query: &str,
    entries: impl Iterator<Item = &'a T>,
    id_name: impl Fn(&T) -> (&str, &str),
) -> Result<&'a T> {
    let query = query.trim();
    let mut named = Vec::new();
    for entry in entries {
        let (id, name) = id_name(entry);
        if id == query {
            return Ok(entry);
        }
        if name.to_lowercase() == query.to_lowercase() {
            named.push(entry);
        }
    }
    match named.as_slice() {
        [] => bail!("{what} not found: {query}"),
        [one] => Ok(*one),
        many => bail!(
            "several {what}s are called `{query}` — use an id: {}",
            many.iter()
                .map(|e| id_name(e).0)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Folder id from id or (case-insensitive) name. `null` / `none` / empty → `None`.
pub fn resolve_folder_id(session: &Session, query: &str) -> Result<Option<String>> {
    let q = query.trim();
    if q.is_empty() || q.eq_ignore_ascii_case("null") || q.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    Ok(Some(resolve_folder(session, q)?.id.clone()))
}

fn resolve_folder<'a>(session: &'a Session, query: &str) -> Result<&'a DecryptedFolder> {
    pick("folder", query, session.folders().iter(), |f| {
        (&f.id, &f.name)
    })
}

/// Collection by id or name, looking only in organization `org` when given.
fn resolve_collection<'a>(
    session: &'a Session,
    query: &str,
    org: Option<&str>,
) -> Result<&'a DecryptedCollection> {
    let candidates = session
        .collections()
        .iter()
        .filter(|c| org.is_none() || c.organization_id.as_deref() == org);
    pick("collection", query, candidates, |c| (&c.id, &c.name))
}

fn resolve_org<'a>(session: &'a Session, query: &str) -> Result<&'a DecryptedOrganization> {
    pick("organization", query, session.organizations().iter(), |o| {
        (&o.id, &o.name)
    })
}

/// Organization and collections for an item, each given by id or name.
///
/// The organization may be left out when collections are given, and the collections when the
/// organization has only one that accepts items. `None` = personal vault.
fn resolve_placement(
    session: &Session,
    org: Option<String>,
    collections: &[String],
) -> Result<Option<OrgPlacement>> {
    let org_id = match (org, collections.first()) {
        (Some(org), _) => resolve_org(session, &org)?.id.clone(),
        (None, Some(first)) => resolve_collection(session, first, None)?
            .organization_id
            .clone()
            .ok_or_else(|| anyhow!("collection has no organization"))?,
        (None, None) => return Ok(None),
    };
    if collections.is_empty() {
        let available = session
            .share_targets()
            .into_iter()
            .find(|g| g.organization_id == org_id)
            .map(|g| g.collections)
            .unwrap_or_default();
        return match available.as_slice() {
            [] => bail!("this organization has no collection you can add items to"),
            [one] => Ok(Some(OrgPlacement::new(org_id, vec![one.id.clone()]))),
            many => bail!(
                "choose at least one collection: {}",
                many.iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
    }
    let ids = collections
        .iter()
        .map(|c| Ok(resolve_collection(session, c, Some(&org_id))?.id.clone()))
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(OrgPlacement::new(org_id, ids)))
}

fn collection_json(session: &Session, c: &DecryptedCollection) -> Value {
    let org = c
        .organization_id
        .as_deref()
        .and_then(|id| session.organization(id));
    json!({
        "object": "collection", "id": c.id, "name": c.name,
        "organizationId": c.organization_id,
        "organizationName": org.map(|o| &o.name),
        "readOnly": c.read_only && !org.is_some_and(|o| o.can_edit_any_collection()),
        "canManage": session.can_manage_collection(c),
    })
}

fn organization_json(o: &DecryptedOrganization) -> Value {
    json!({
        "object": "organization", "id": o.id, "name": o.name,
        "canCreateCollections": o.can_create_collections(),
    })
}

fn saved_item(session: &Session, id: &str) -> Value {
    session
        .get_item(id)
        .map(item_json)
        .unwrap_or_else(|| json!({ "id": id }))
}

fn saved_collection(session: &Session, id: &str) -> Value {
    session
        .collection(id)
        .map(|c| collection_json(session, c))
        .unwrap_or_else(|| json!({ "id": id }))
}

fn saved_organization(session: &Session, id: &str) -> Value {
    session
        .organization(id)
        .map(organization_json)
        .unwrap_or_else(|| json!({ "id": id }))
}

/// Scalar field of an item (`password`, `username`, `totp`, `uri`, `name`, `notes`, `custom:<n>`).
pub fn item_field(item: &DecryptedItem, field: &str) -> Result<Option<String>> {
    Ok(match field {
        "password" => item.password.clone(),
        "username" => item.username.clone(),
        "totp" => item
            .totp
            .as_deref()
            .and_then(|s| vault_session::totp_from_secret(s).ok()),
        "uri" => item.primary_uri().map(str::to_string),
        "name" => Some(item.name.clone()),
        "notes" => item.notes.clone(),
        "id" => Some(item.id.clone()),
        custom if custom.starts_with("custom:") => {
            let name = custom.trim_start_matches("custom:");
            item.custom_fields
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(name))
                .map(|f| f.value.clone())
        }
        other => {
            bail!("unknown field `{other}` (password|username|totp|uri|name|notes|custom:<name>)")
        }
    })
}

// ---------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------

pub fn template_json(kind: &str) -> Result<Value> {
    let login = json!({
        "uris": [{ "match": null, "uri": "" }],
        "username": "", "password": "", "totp": ""
    });
    Ok(match kind {
        "item" => json!({
            "organizationId": null, "collectionIds": null, "folderId": null,
            "type": 1, "name": "Item name", "notes": "Some notes about this item.",
            "favorite": false, "fields": [], "login": null, "secureNote": null,
            "card": null, "identity": null, "reprompt": 0
        }),
        "item.field" => json!({ "name": "Field name", "value": "Some value", "type": 0 }),
        "item.login" => login,
        "item.login.uri" => json!({ "match": null, "uri": "" }),
        "item.card" => json!({
            "cardholderName": "John Doe", "brand": "visa", "number": "4242424242424242",
            "expMonth": "04", "expYear": "2023", "code": "123"
        }),
        "item.identity" => json!({
            "title": "Mr", "firstName": "John", "middleName": "William", "lastName": "Doe",
            "address1": "123 Main St", "address2": null, "address3": null,
            "city": "New York", "state": "NY", "postalCode": "10001", "country": "US",
            "company": "Acme", "email": "john@example.com", "phone": "5555551234",
            "ssn": "000-00-0000", "username": "jdoe", "passportNumber": "", "licenseNumber": ""
        }),
        "item.securenote" => json!({ "type": 0 }),
        "item.sshkey" => json!({ "privateKey": "", "publicKey": "", "keyFingerprint": "" }),
        "folder" => json!({ "name": "Folder name" }),
        "send.text" => json!({
            "type": 0, "name": "Send name", "notes": null,
            "text": { "text": "Some text", "hidden": false }
        }),
        other => bail!(
            "unknown template `{other}` (item|item.field|item.login|item.login.uri|item.card|\
             item.identity|item.securenote|item.sshkey|folder|send.text)"
        ),
    })
}

// ---------------------------------------------------------------------------
// Drafts from JSON
// ---------------------------------------------------------------------------

fn item_type_of(v: &Value) -> Result<ItemType> {
    match v.get("type") {
        Some(Value::Number(n)) => Ok(ItemType::from_u8(n.as_u64().unwrap_or(0) as u8)),
        Some(Value::String(s)) => Ok(match s.to_lowercase().as_str() {
            "login" | "1" => ItemType::Login,
            "note" | "securenote" | "2" => ItemType::SecureNote,
            "card" | "3" => ItemType::Card,
            "identity" | "4" => ItemType::Identity,
            "sshkey" | "ssh" | "5" => ItemType::SshKey,
            _ => ItemType::Unknown,
        }),
        _ => bail!("item JSON is missing `type`"),
    }
}

fn draft_from_json(v: &Value) -> Result<ItemDraft> {
    let ty = item_type_of(v)?;
    let name = opt_str(v, "/name").ok_or_else(|| anyhow!("item JSON is missing `name`"))?;
    let notes = opt_str(v, "/notes");
    let folder_id = opt_str(v, "/folderId");
    let favorite = v.get("favorite").and_then(Value::as_bool).unwrap_or(false);
    let reprompt = p_bool(v, "reprompt");
    Ok(match ty {
        ItemType::Login => {
            let uris = v
                .pointer("/login/uris")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|u| {
                            Some(DecryptedUri {
                                uri: u.get("uri")?.as_str()?.to_string(),
                                match_type: u
                                    .get("match")
                                    .and_then(Value::as_i64)
                                    .map(|m| m as i32),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            ItemDraft::Login(LoginDraft {
                name,
                username: opt_str(v, "/login/username"),
                password: opt_str(v, "/login/password"),
                totp: opt_str(v, "/login/totp"),
                uris,
                notes,
                folder_id,
                favorite,
                reprompt,
            })
        }
        ItemType::SecureNote => ItemDraft::Note(NoteDraft {
            name,
            notes,
            folder_id,
            favorite,
            reprompt,
        }),
        ItemType::Card => ItemDraft::Card(CardDraft {
            name,
            cardholder_name: opt_str(v, "/card/cardholderName"),
            brand: opt_str(v, "/card/brand"),
            number: opt_str(v, "/card/number"),
            exp_month: opt_str(v, "/card/expMonth"),
            exp_year: opt_str(v, "/card/expYear"),
            code: opt_str(v, "/card/code"),
            notes,
            folder_id,
            favorite,
            reprompt,
        }),
        ItemType::Identity => ItemDraft::Identity(IdentityDraft {
            name,
            title: opt_str(v, "/identity/title"),
            first_name: opt_str(v, "/identity/firstName"),
            middle_name: opt_str(v, "/identity/middleName"),
            last_name: opt_str(v, "/identity/lastName"),
            address1: opt_str(v, "/identity/address1"),
            address2: opt_str(v, "/identity/address2"),
            address3: opt_str(v, "/identity/address3"),
            city: opt_str(v, "/identity/city"),
            state: opt_str(v, "/identity/state"),
            postal_code: opt_str(v, "/identity/postalCode"),
            country: opt_str(v, "/identity/country"),
            company: opt_str(v, "/identity/company"),
            email: opt_str(v, "/identity/email"),
            phone: opt_str(v, "/identity/phone"),
            ssn: opt_str(v, "/identity/ssn"),
            username: opt_str(v, "/identity/username"),
            passport_number: opt_str(v, "/identity/passportNumber"),
            license_number: opt_str(v, "/identity/licenseNumber"),
            notes,
            folder_id,
            favorite,
            reprompt,
        }),
        ItemType::SshKey => ItemDraft::SshKey(SshKeyDraft {
            name,
            private_key: opt_str(v, "/sshKey/privateKey"),
            public_key: opt_str(v, "/sshKey/publicKey"),
            fingerprint: opt_str(v, "/sshKey/keyFingerprint"),
            notes,
            folder_id,
            favorite,
            reprompt,
        }),
        ItemType::Unknown => bail!("unsupported item type"),
    })
}

/// Custom fields of item JSON; `None` when the key is absent.
fn fields_from_json(v: &Value) -> Result<Option<Vec<DecryptedField>>> {
    let list = match v.get("fields") {
        None => return Ok(None),
        Some(Value::Null) => return Ok(Some(Vec::new())),
        Some(Value::Array(list)) => list,
        Some(_) => bail!("`fields` must be a list"),
    };
    list.iter()
        .map(|f| {
            let name = opt_str(f, "/name").ok_or_else(|| anyhow!("custom field without `name`"))?;
            let value = match f.get("value") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
            };
            let field_type = f.get("type").and_then(Value::as_u64).unwrap_or(0);
            Ok(DecryptedField {
                name,
                value,
                field_type: DecryptedFieldType::from_u8(u8::try_from(field_type)?),
                linked_id: f
                    .get("linkedId")
                    .and_then(Value::as_u64)
                    .map(u32::try_from)
                    .transpose()?,
            })
        })
        .collect::<Result<_>>()
        .map(Some)
}

fn id_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

pub fn status_json(session: &Session) -> Value {
    let status = match session.status() {
        SessionStatus::Unlocked => "unlocked",
        SessionStatus::Locked => "locked",
        _ => "unauthenticated",
    };
    json!({
        "serverUrl": session.server_url(),
        "lastSync": session.last_synced_at().map(|d| d.to_rfc3339()),
        "userEmail": session.email(),
        "status": status,
        "offline": session.is_offline(),
    })
}

fn list_items(session: &Session, params: &Value) -> Result<Value> {
    let folder_id = match p_str(params, "folder") {
        Some(f) => resolve_folder_id(session, &f)?,
        None => None,
    };
    let folder_filter = p_str(params, "folder").is_some();
    let type_filter = p_str(params, "type").map(|t| t.to_lowercase());
    let search = p_str(params, "search").map(|s| s.to_lowercase());
    let org = p_str(params, "organization")
        .map(|q| resolve_org(session, &q).map(|o| o.id.clone()))
        .transpose()?;
    let collection = p_str(params, "collection")
        .map(|q| resolve_collection(session, &q, org.as_deref()).map(|c| c.id.clone()))
        .transpose()?;
    let trash = p_bool(params, "trash");
    let url = p_str(params, "url");
    let groups = if url.is_some() {
        session.uri_equivalent_groups()
    } else {
        Vec::new()
    };

    let mut rows = Vec::new();
    for item in session.items() {
        if item.deleted != trash {
            continue;
        }
        if folder_filter && item.folder_id != folder_id {
            continue;
        }
        if let Some(c) = &collection {
            if !item.collection_ids.iter().any(|x| x == c) {
                continue;
            }
        }
        if let Some(o) = &org {
            if item.organization_id.as_deref() != Some(o.as_str()) {
                continue;
            }
        }
        if let Some(t) = &type_filter {
            let numeric = item.item_type.as_u8().map(|n| n.to_string());
            let ok = item.item_type.label().eq_ignore_ascii_case(t)
                || format!("{:?}", item.item_type).to_lowercase() == *t
                || numeric.as_deref() == Some(t.as_str());
            if !ok {
                continue;
            }
        }
        if let Some(u) = &url {
            if !item_matches_uri_decrypted(&item.uris, u, &groups) {
                continue;
            }
        }
        if let Some(q) = &search {
            let hay = format!(
                "{} {} {} {}",
                item.name,
                item.username.as_deref().unwrap_or(""),
                item.notes.as_deref().unwrap_or(""),
                item.uris
                    .iter()
                    .map(|u| u.uri.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            )
            .to_lowercase();
            if !hay.contains(q) {
                continue;
            }
        }
        rows.push(item_json(item));
    }
    Ok(Value::Array(rows))
}

fn do_list(session: &Session, params: &Value) -> Result<Value> {
    let object = p_str(params, "object").unwrap_or_else(|| "items".into());
    match object.as_str() {
        "items" => list_items(session, params),
        "folders" => {
            let search = p_str(params, "search").map(|s| s.to_lowercase());
            Ok(Value::Array(
                session
                    .folders()
                    .iter()
                    .filter(|f| {
                        search
                            .as_ref()
                            .is_none_or(|q| f.name.to_lowercase().contains(q))
                    })
                    .map(|f| folder_json(&f.id, &f.name))
                    .collect(),
            ))
        }
        "collections" | "org-collections" => {
            let org = p_str(params, "organization")
                .map(|q| resolve_org(session, &q).map(|o| o.id.clone()))
                .transpose()?;
            Ok(Value::Array(
                session
                    .collections()
                    .iter()
                    .filter(|c| org.is_none() || c.organization_id == org)
                    .map(|c| collection_json(session, c))
                    .collect(),
            ))
        }
        "organizations" => Ok(Value::Array(
            session
                .organizations()
                .iter()
                .map(organization_json)
                .collect(),
        )),
        "sends" => Ok(Value::Array(
            session.sends().iter().map(send_json).collect(),
        )),
        other => {
            bail!("unknown list object `{other}` (items|folders|collections|organizations|sends)")
        }
    }
}

async fn do_get(session: &mut Session, params: &Value) -> Result<Value> {
    let what = p_str(params, "what").unwrap_or_else(|| "item".into());
    let query = p_str(params, "query");
    let uri = p_str(params, "uri");

    let find_item = |session: &Session| -> Result<DecryptedItem> {
        if let Some(target) = &uri {
            let groups = session.uri_equivalent_groups();
            return session
                .items()
                .iter()
                .find(|i| !i.deleted && item_matches_uri_decrypted(&i.uris, target, &groups))
                .cloned()
                .ok_or_else(|| anyhow!("no login matches uri `{target}`"));
        }
        let q = query
            .as_deref()
            .ok_or_else(|| anyhow!("provide an item id/name or --uri"))?;
        resolve_item(session, q).cloned()
    };

    match what.as_str() {
        "item" => Ok(item_json(&find_item(session)?)),
        "password" | "username" | "totp" | "uri" | "notes" | "name" => {
            let item = find_item(session)?;
            match item_field(&item, &what)? {
                Some(v) => Ok(Value::String(v)),
                None => bail!("field `{what}` empty on item"),
            }
        }
        f if f.starts_with("custom:") => {
            let item = find_item(session)?;
            match item_field(&item, f)? {
                Some(v) => Ok(Value::String(v)),
                None => bail!("field `{f}` empty on item"),
            }
        }
        "exposed" => {
            let item = find_item(session)?;
            let pw = item
                .password
                .as_deref()
                .ok_or_else(|| anyhow!("item has no password"))?;
            let n = vault_session::hibp_password_pwned_count(pw)
                .await
                .map_err(|e| anyhow!("HIBP lookup failed: {e}"))?;
            Ok(Value::String(if n == 0 {
                "Not exposed".to_string()
            } else {
                format!("Exposed {n} time(s) in data breaches")
            }))
        }
        "folder" => {
            let q = p_req(params, "query")?;
            let f = resolve_folder(session, &q)?;
            Ok(folder_json(&f.id, &f.name))
        }
        "collection" => {
            let q = p_req(params, "query")?;
            Ok(collection_json(
                session,
                resolve_collection(session, &q, None)?,
            ))
        }
        "organization" | "org" => {
            let q = p_req(params, "query")?;
            Ok(organization_json(resolve_org(session, &q)?))
        }
        "template" => template_json(&p_req(params, "query")?),
        "fingerprint" => Ok(Value::String(session.fingerprint_phrase()?)),
        "send" => {
            let q = p_req(params, "query")?;
            let s = session
                .sends()
                .iter()
                .find(|s| s.id == q || s.name.eq_ignore_ascii_case(&q))
                .ok_or_else(|| anyhow!("send not found: {q}"))?;
            Ok(send_json(s))
        }
        other => bail!(
            "unknown get target `{other}` (item|password|username|uri|totp|notes|exposed|folder|\
             collection|organization|template|fingerprint|send)"
        ),
    }
}

/// Id of the collection in `query`, optionally narrowed by `organization`.
fn param_collection(session: &Session, params: &Value) -> Result<String> {
    let org = p_str(params, "organization")
        .map(|q| resolve_org(session, &q).map(|o| o.id.clone()))
        .transpose()?;
    let q = p_req(params, "query")?;
    Ok(resolve_collection(session, &q, org.as_deref())?.id.clone())
}

/// Run one operation against an unlocked session.
pub async fn dispatch(session: &mut Session, method: &str, params: &Value) -> Result<Value> {
    session.touch();
    match method {
        "status" => Ok(status_json(session)),
        "sync" => {
            session.sync().await.context("sync")?;
            Ok(json!({ "synced": session.items().len() }))
        }
        "sync.changed" => {
            session.sync_if_changed().await.context("sync")?;
            Ok(Value::Null)
        }
        "list" => do_list(session, params),
        "get" => do_get(session, params).await,
        "generate" => {
            let g = |k: &str| p_bool(params, k);
            let num = |k: &str, d: usize| {
                p_str(params, k)
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(d)
            };
            // bw semantics: character classes are on unless explicitly set to 0/false.
            let off = |k: &str| params.get(k).is_some() && !g(k);
            let value = generate_value(GenerateOpts {
                length: num("length", 20).clamp(5, 128),
                passphrase: g("passphrase"),
                words: num("words", 4).clamp(3, 20),
                capitalize: g("capitalize"),
                include_number: g("includeNumber"),
                no_uppercase: off("uppercase"),
                no_lowercase: off("lowercase"),
                no_digits: off("number"),
                no_symbols: off("special"),
                avoid_ambiguous: g("avoidAmbiguous"),
                org_policy: Some(session.generator_policy()),
            })?;
            Ok(Value::String(value))
        }
        "item.create" => {
            let item = params
                .get("item")
                .ok_or_else(|| anyhow!("missing parameter `item`"))?;
            let mut item = item.clone();
            if let Some(f) = opt_str(&item, "/folderId") {
                item["folderId"] = json!(resolve_folder_id(session, &f)?);
            }
            let placement = resolve_placement(
                session,
                opt_str(&item, "/organizationId"),
                &id_list(item.get("collectionIds")),
            )?;
            let draft = draft_from_json(&item)?;
            let fields = fields_from_json(&item)?.unwrap_or_default();
            let id = session
                .create_item(&draft, &fields, placement.as_ref())
                .await?;
            Ok(saved_item(session, &id))
        }
        "item.edit" => {
            let q = p_req(params, "query")?;
            let current = resolve_item(session, &q)?.clone();
            let id = current.id.clone();
            let mut merged = item_json(&current);
            let no_changes = json!({});
            let patch = params.get("item").unwrap_or(&no_changes);
            deep_merge(&mut merged, patch);

            // Check everything before the first change, so a bad request changes nothing.
            if let Some(f) = opt_str(&merged, "/folderId") {
                merged["folderId"] = json!(resolve_folder_id(session, &f)?);
            }
            let draft = draft_from_json(&merged)?;
            if draft.item_type() != current.item_type {
                bail!("the type of an existing item cannot be changed");
            }
            let fields = fields_from_json(patch)?;
            let collections = id_list(patch.get("collectionIds"));
            let org = opt_str(patch, "/organizationId");
            let placement = match current.organization_id.clone() {
                None => resolve_placement(session, org, &collections)?,
                Some(own) => {
                    if let Some(org) = org {
                        if resolve_org(session, &org)?.id != own {
                            bail!("items cannot be moved to another organization");
                        }
                    } else if patch.get("organizationId").is_some_and(Value::is_null) {
                        bail!("organization items cannot be moved back to the personal vault");
                    }
                    if collections.is_empty() {
                        None
                    } else {
                        resolve_placement(session, Some(own), &collections)?
                    }
                }
            };

            session.update_item(&id, &draft, fields.as_deref()).await?;
            if let Some(p) = placement {
                if current.organization_id.is_none() {
                    session
                        .share_item(&id, &p.organization_id, &p.collection_ids)
                        .await?;
                } else if p.collection_ids != current.collection_ids {
                    session.set_item_collections(&id, &p.collection_ids).await?;
                }
            }
            Ok(saved_item(session, &id))
        }
        "item.collections" => {
            let q = p_req(params, "query")?;
            let item = resolve_item(session, &q)?;
            let (id, org) = (item.id.clone(), item.organization_id.clone());
            let org = org.ok_or_else(|| anyhow!("item does not belong to an organization"))?;
            let names = id_list(params.get("collections"));
            if names.is_empty() {
                bail!("missing parameter `collections`");
            }
            if let Some(p) = resolve_placement(session, Some(org), &names)? {
                session.set_item_collections(&id, &p.collection_ids).await?;
            }
            Ok(saved_item(session, &id))
        }
        "item.delete" => {
            let q = p_req(params, "query")?;
            let id = resolve_item(session, &q)?.id.clone();
            let permanent = p_bool(params, "permanent");
            if permanent {
                session.hard_delete(&id).await?;
            } else {
                session.soft_delete(&id).await?;
            }
            Ok(json!({ "deleted": id, "permanent": permanent }))
        }
        "item.restore" => {
            let q = p_req(params, "query")?;
            let item = session
                .items()
                .iter()
                .find(|i| i.id == q || i.name.eq_ignore_ascii_case(&q))
                .filter(|i| i.deleted)
                .ok_or_else(|| anyhow!("no deleted item matches `{q}`"))?;
            let id = item.id.clone();
            session.restore(&id).await?;
            Ok(json!({ "restored": id }))
        }
        "item.move" => {
            let q = p_req(params, "query")?;
            let id = resolve_item(session, &q)?.id.clone();
            let folder = p_str(params, "folder").unwrap_or_default();
            let fid = resolve_folder_id(session, &folder)?;
            session.move_to_folder(&id, fid.clone()).await?;
            Ok(json!({ "moved": id, "folderId": fid }))
        }
        "item.share" => {
            let q = p_req(params, "query")?;
            let id = resolve_item(session, &q)?.id.clone();
            let placement = resolve_placement(
                session,
                Some(p_req(params, "organization")?),
                &id_list(params.get("collections")),
            )?
            .ok_or_else(|| anyhow!("missing parameter `organization`"))?;
            let (org, cols) = (placement.organization_id, placement.collection_ids);
            session.share_item(&id, &org, &cols).await?;
            Ok(json!({ "shared": id, "organizationId": org, "collectionIds": cols }))
        }
        "organization.create" => {
            let name = p_req(params, "name")?;
            let collection =
                p_str(params, "collection").unwrap_or_else(|| "Default collection".into());
            let id = session.create_organization(&name, &collection).await?;
            Ok(saved_organization(session, &id))
        }
        "organization.edit" => {
            let q = p_req(params, "query")?;
            let id = resolve_org(session, &q)?.id.clone();
            session
                .rename_organization(&id, &p_req(params, "name")?)
                .await?;
            Ok(saved_organization(session, &id))
        }
        "collection.create" => {
            let org = resolve_org(session, &p_req(params, "organization")?)?
                .id
                .clone();
            let id = session
                .create_collection(&org, &p_req(params, "name")?)
                .await?;
            Ok(saved_collection(session, &id))
        }
        "collection.edit" => {
            let id = param_collection(session, params)?;
            session
                .rename_collection(&id, &p_req(params, "name")?)
                .await?;
            Ok(saved_collection(session, &id))
        }
        "collection.delete" => {
            let id = param_collection(session, params)?;
            session.delete_collection(&id).await?;
            Ok(json!({ "deleted": id }))
        }
        "folder.create" => {
            let name = p_req(params, "name")?;
            let id = session.create_folder(&name).await?;
            Ok(folder_json(&id, &name))
        }
        "folder.edit" => {
            let q = p_req(params, "query")?;
            let name = p_req(params, "name")?;
            let id = resolve_folder(session, &q)?.id.clone();
            session.rename_folder(&id, &name).await?;
            Ok(folder_json(&id, &name))
        }
        "folder.delete" => {
            let q = p_req(params, "query")?;
            let id = resolve_folder(session, &q)?.id.clone();
            session.delete_folder(&id).await?;
            Ok(json!({ "deleted": id }))
        }
        "send.create" => {
            let name = p_str(params, "name");
            let mut opts = vault_session::SendOptions {
                notes: p_str(params, "notes"),
                password: p_str(params, "password"),
                max_access_count: p_str(params, "maxAccess").and_then(|v| v.parse().ok()),
                hide_email: p_bool(params, "hideEmail"),
                hidden_text: p_bool(params, "hidden"),
                ..Default::default()
            };
            let now = chrono::Utc::now();
            if let Some(d) = p_str(params, "expires") {
                opts.expiration_date = Some(vault_session::parse_send_date(&d, now)?);
            }
            if let Some(d) = p_str(params, "deleteIn") {
                opts.deletion_date = Some(vault_session::parse_send_date(&d, now)?);
            }
            let id = if let Some(file) = p_str(params, "file") {
                let path = std::path::PathBuf::from(&file);
                let name = name.clone().unwrap_or_else(|| {
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("Send")
                        .to_string()
                });
                session.create_file_send(&name, &path, &opts).await?
            } else {
                let text = p_req(params, "text")?;
                let name = name.clone().unwrap_or_else(|| "Send".into());
                session.create_send(&name, &text, &opts).await?
            };
            let url = session.send_share_link(&id).ok();
            Ok(json!({ "id": id, "name": name, "url": url }))
        }
        "send.list" => Ok(Value::Array(
            session.sends().iter().map(send_json).collect(),
        )),
        "send.delete" => {
            let q = p_req(params, "query")?;
            let id = session
                .sends()
                .iter()
                .find(|s| s.id == q || s.name.eq_ignore_ascii_case(&q))
                .map(|s| s.id.clone())
                .ok_or_else(|| anyhow!("send not found: {q}"))?;
            session.delete_send(&id).await?;
            Ok(json!({ "deleted": id }))
        }
        "send.link" => {
            let q = p_req(params, "query")?;
            let id = session
                .sends()
                .iter()
                .find(|s| s.id == q || s.name.eq_ignore_ascii_case(&q))
                .map(|s| s.id.clone())
                .ok_or_else(|| anyhow!("send not found: {q}"))?;
            Ok(json!({ "id": id, "url": session.send_share_link(&id)? }))
        }
        other => bail!("unknown method `{other}`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_overrides_nested() {
        let mut a = json!({ "name": "a", "login": { "username": "u", "password": "p" } });
        deep_merge(
            &mut a,
            &json!({ "login": { "password": "q" }, "name": "b" }),
        );
        assert_eq!(a["login"]["username"], "u");
        assert_eq!(a["login"]["password"], "q");
        assert_eq!(a["name"], "b");
    }

    #[test]
    fn parses_raw_and_base64_input() {
        let raw = r#"{"type":1,"name":"x"}"#;
        assert_eq!(parse_item_input(raw).unwrap()["name"], "x");
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
        assert_eq!(parse_item_input(&b64).unwrap()["type"], 1);
        assert!(parse_item_input("!!!").is_err());
    }

    #[test]
    fn login_draft_from_json() {
        let v = json!({
            "type": 1, "name": "Site", "favorite": true,
            "login": { "username": "me", "password": "pw",
                       "uris": [{ "match": 1, "uri": "https://a.example" }] }
        });
        match draft_from_json(&v).unwrap() {
            ItemDraft::Login(d) => {
                assert_eq!(d.username.as_deref(), Some("me"));
                assert_eq!(d.uris.len(), 1);
                assert_eq!(d.uris[0].match_type, Some(1));
                assert!(d.favorite);
            }
            _ => panic!("expected login"),
        }
    }

    #[test]
    fn templates_exist() {
        assert!(template_json("item.login").is_ok());
        assert!(template_json("nope").is_err());
    }
}
