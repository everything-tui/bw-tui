//! The tools offered over MCP: names, descriptions and argument schemas.

use anyhow::{bail, Result};
use serde_json::{json, Map, Value};

pub struct Tool {
    pub name: &'static str,
    description: &'static str,
    /// Changes nothing in the vault.
    pub reads: bool,
    /// Removes something or replaces existing values.
    destructive: bool,
    pub schema: fn() -> Value,
}

impl Tool {
    pub fn describe(&self) -> Value {
        json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": (self.schema)(),
            "annotations": {
                "readOnlyHint": self.reads,
                "destructiveHint": self.destructive,
                "openWorldHint": false,
            },
        })
    }
}

pub fn find_tool(name: &str) -> Option<&'static Tool> {
    tools().iter().find(|t| t.name == name)
}

const fn read(name: &'static str, description: &'static str, schema: fn() -> Value) -> Tool {
    Tool {
        name,
        description,
        reads: true,
        destructive: false,
        schema,
    }
}

const fn add(name: &'static str, description: &'static str, schema: fn() -> Value) -> Tool {
    Tool {
        name,
        description,
        reads: false,
        destructive: false,
        schema,
    }
}

const fn change(name: &'static str, description: &'static str, schema: fn() -> Value) -> Tool {
    Tool {
        name,
        description,
        reads: false,
        destructive: true,
        schema,
    }
}

pub fn tools() -> &'static [Tool] {
    const TOOLS: &[Tool] = &[
        read(
            "status",
            "Whether the vault is unlocked, and for which account.",
            nothing,
        ),
        read("sync", "Fetch the latest vault from the server.", nothing),
        read(
            "list_items",
            "Search vault items. Returns names, usernames and where items live, never secrets.",
            list_items,
        ),
        read(
            "get_item",
            "All details of one item, by id or name. Secrets show as \"[hidden]\".",
            || object(json!({ "item": text("Item id or name") }), &["item"]),
        ),
        read(
            "reveal_secret",
            "Return one secret of an item in plain text. Only use this when the user needs the \
             value itself.",
            || {
                object(
                    json!({
                        "item": text("Item id or name"),
                        "field": text("password, totp (current code), notes, card_number, \
                            card_code, ssn, passport_number, license_number, ssh_private_key or \
                            custom:<field name>"),
                    }),
                    &["item", "field"],
                )
            },
        ),
        read(
            "generate_password",
            "Generate a password or passphrase without saving it.",
            || {
                object(
                    json!({
                        "length": number("Password length, 5 to 128 (default 20)"),
                        "symbols": flag("Include symbols (default true)"),
                        "passphrase": flag("Words instead of characters"),
                        "words": number("Words in a passphrase (default 4)"),
                    }),
                    &[],
                )
            },
        ),
        read("list_folders", "All personal folders.", nothing),
        read(
            "list_organizations",
            "Organizations this account belongs to.",
            nothing,
        ),
        read("list_collections", "Collections of organizations.", || {
            object(
                json!({ "organization": text("Only this organization (id or name)") }),
                &[],
            )
        }),
        add(
            "create_item",
            "Create a login, secure note, card, identity or SSH key.",
            || item_schema(false),
        ),
        change(
            "update_item",
            "Change an item. Only what you pass changes; null clears a value.",
            || item_schema(true),
        ),
        add("move_item", "Put an item in a folder.", || {
            object(
                json!({
                    "id": text("Item id"),
                    "folder": nullable("Folder id or name; null for no folder"),
                }),
                &["id", "folder"],
            )
        }),
        change(
            "share_item",
            "Move a personal item into an organization, where its members can see it. This \
             cannot be undone.",
            || {
                object(
                    json!({
                        "id": text("Item id"),
                        "organization": text("Organization id or name"),
                        "collections": texts("Collection ids or names; may be left out if the \
                            organization has only one"),
                    }),
                    &["id", "organization"],
                )
            },
        ),
        change(
            "set_item_collections",
            "Replace the collections an organization item is in.",
            || {
                object(
                    json!({
                        "id": text("Item id"),
                        "collections": texts("Collection ids or names"),
                    }),
                    &["id", "collections"],
                )
            },
        ),
        change("delete_item", "Move an item to the trash.", || {
            object(
                json!({
                    "id": text("Item id"),
                    "permanent": flag("Delete forever instead. Only when the user asked for it"),
                }),
                &["id"],
            )
        }),
        add("restore_item", "Take an item out of the trash.", || {
            object(json!({ "id": text("Item id") }), &["id"])
        }),
        add("create_folder", "Create a personal folder.", || {
            object(
                json!({ "name": text("Folder name; use / for nesting") }),
                &["name"],
            )
        }),
        change("rename_folder", "Rename a folder.", || rename("folder")),
        change(
            "delete_folder",
            "Delete a folder. Its items stay in the vault.",
            || object(json!({ "folder": text("Folder id or name") }), &["folder"]),
        ),
        add(
            "create_collection",
            "Create a collection in an organization.",
            || {
                object(
                    json!({
                        "organization": text("Organization id or name"),
                        "name": text("Collection name"),
                    }),
                    &["organization", "name"],
                )
            },
        ),
        change("rename_collection", "Rename a collection.", || {
            rename("collection")
        }),
        change(
            "delete_collection",
            "Delete a collection. Its items stay in the organization.",
            || {
                object(
                    json!({ "collection": text("Collection id or name") }),
                    &["collection"],
                )
            },
        ),
        add(
            "create_organization",
            "Create an organization to share items with other people.",
            || {
                object(
                    json!({
                        "name": text("Organization name"),
                        "collection": text("Name of its first collection"),
                    }),
                    &["name"],
                )
            },
        ),
        change("rename_organization", "Rename an organization.", || {
            rename("organization")
        }),
    ];
    TOOLS
}

// ── Schemas ─────────────────────────────────────────────────────────────────

fn text(description: &str) -> Value {
    json!({ "type": "string", "description": description })
}

fn nullable(description: &str) -> Value {
    json!({ "type": ["string", "null"], "description": description })
}

fn texts(description: &str) -> Value {
    json!({ "type": "array", "items": { "type": "string" }, "description": description })
}

fn number(description: &str) -> Value {
    json!({ "type": "integer", "minimum": 0, "description": description })
}

fn flag(description: &str) -> Value {
    json!({ "type": "boolean", "description": description })
}

fn object(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

fn nothing() -> Value {
    object(json!({}), &[])
}

fn rename(what: &str) -> Value {
    let mut properties = Map::new();
    properties.insert(what.into(), text(&format!("Current {what} id or name")));
    properties.insert("name".into(), text("New name"));
    object(Value::Object(properties), &[what, "name"])
}

fn list_items() -> Value {
    object(
        json!({
            "search": text("Text in name, username, notes or address"),
            "type": { "type": "string", "enum": ITEM_TYPES },
            "folder": text("Folder id or name; \"none\" for items without folder"),
            "organization": text("Organization id or name"),
            "collection": text("Collection id or name"),
            "url": text("Logins matching this address"),
            "trash": flag("List deleted items instead"),
            "limit": number("Most items to return (default 50)"),
            "offset": number("Items to skip"),
        }),
        &[],
    )
}

const ITEM_TYPES: [&str; 5] = ["login", "note", "card", "identity", "sshkey"];

fn item_schema(update: bool) -> Value {
    let values = |names: &[&str]| -> Map<String, Value> {
        names
            .iter()
            .map(|n| (n.to_string(), json!({ "type": ["string", "null"] })))
            .collect()
    };
    let mut login = values(&["username", "password"]);
    login.insert(
        "generate_password".into(),
        flag("Set a new random password without showing it"),
    );
    login.insert(
        "totp".into(),
        nullable("Authenticator key or otpauth:// address"),
    );
    login.insert("uris".into(), texts("All website addresses"));
    let card = values(&[
        "cardholderName",
        "brand",
        "number",
        "expMonth",
        "expYear",
        "code",
    ]);
    let identity = values(&[
        "title",
        "firstName",
        "middleName",
        "lastName",
        "address1",
        "address2",
        "address3",
        "city",
        "state",
        "postalCode",
        "country",
        "company",
        "email",
        "phone",
        "ssn",
        "username",
        "passportNumber",
        "licenseNumber",
    ]);
    let ssh_key = values(&["privateKey", "publicKey", "keyFingerprint"]);
    let mut properties = json!({
        "name": text("Item name"),
        "notes": nullable("Notes; the content of a secure note"),
        "favorite": flag("Mark as favorite"),
        "reprompt": flag("Ask for the master password before showing secrets"),
        "folder": nullable("Folder id or name; null for no folder"),
        "login": object(Value::Object(login), &[]),
        "card": object(Value::Object(card), &[]),
        "identity": object(Value::Object(identity), &[]),
        "sshKey": object(Value::Object(ssh_key), &[]),
        "fields": {
            "type": "array",
            "description": "Custom fields to add or change, by name; a null value removes one",
            "items": object(
                json!({
                    "name": text("Field name"),
                    "value": nullable("Field value"),
                    "hidden": flag("Treat the value as a secret"),
                }),
                &["name", "value"],
            ),
        },
    });
    if update {
        properties["id"] = text("Item id");
        return object(properties, &["id"]);
    }
    properties["type"] = json!({ "type": "string", "enum": ITEM_TYPES });
    properties["organization"] =
        text("Create in this organization (id or name) instead of the personal vault");
    properties["collections"] = texts("Collection ids or names in the organization");
    object(properties, &["type", "name"])
}

// ── Validation ──────────────────────────────────────────────────────────────

/// Check arguments against the subset of JSON Schema used above.
///
/// Without this, a misspelled argument would be dropped silently and the assistant would report
/// a change that never happened.
pub fn validate(schema: &Value, value: &Value, path: &str) -> Result<()> {
    let place = if path.is_empty() { "arguments" } else { path };
    let matches = |kind: &str| match kind {
        "string" => value.is_string(),
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_u64(),
        "array" => value.is_array(),
        _ => value.is_object(),
    };
    let kinds: Vec<&str> = match &schema["type"] {
        Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).collect(),
        kind => kind.as_str().into_iter().collect(),
    };
    if !kinds.iter().any(|k| matches(k)) {
        bail!("`{place}` must be {}", kinds.join(" or "));
    }
    if let Some(allowed) = schema["enum"].as_array() {
        if !allowed.contains(value) {
            let allowed: Vec<_> = allowed.iter().filter_map(Value::as_str).collect();
            bail!("`{place}` must be one of: {}", allowed.join(", "));
        }
    }
    for (i, entry) in value.as_array().into_iter().flatten().enumerate() {
        validate(&schema["items"], entry, &format!("{place}[{i}]"))?;
    }
    if let Some(entries) = value.as_object() {
        for required in schema["required"].as_array().into_iter().flatten() {
            let key = required.as_str().unwrap_or_default();
            if !entries.contains_key(key) {
                bail!("missing `{key}` in {place}");
            }
        }
        for (key, entry) in entries {
            let Some(inner) = schema["properties"].get(key) else {
                bail!("unknown `{key}` in {place}");
            };
            let path = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            validate(inner, entry, &path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_only_readers_are_marked_read_only() {
        let mut names: Vec<_> = tools().iter().map(|t| t.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), tools().len());
        for t in tools() {
            let verb = t.name.split('_').next().unwrap();
            let reads = matches!(
                verb,
                "status" | "sync" | "list" | "get" | "reveal" | "generate"
            );
            assert_eq!(t.reads, reads, "{}", t.name);
        }
    }

    #[test]
    fn arguments_are_checked() {
        let schema = item_schema(false);
        let ok = json!({ "type": "login", "name": "x", "login": { "username": null } });
        assert!(validate(&schema, &ok, "").is_ok());
        for (bad, message) in [
            (json!({ "type": "login" }), "missing `name`"),
            (
                json!({ "type": "car", "name": "x" }),
                "`type` must be one of",
            ),
            (
                json!({ "type": "login", "name": "x", "username": "u" }),
                "unknown `username`",
            ),
            (
                json!({ "type": "login", "name": "x", "login": { "uris": [1] } }),
                "`login.uris[0]` must be string",
            ),
        ] {
            let error = validate(&schema, &bad, "").unwrap_err().to_string();
            assert!(error.contains(message), "{error}");
        }
    }
}
