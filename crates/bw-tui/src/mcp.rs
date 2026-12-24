//! MCP server (`bw-tui mcp`): lets AI assistants work with the vault.
//!
//! JSON-RPC 2.0 over stdio, one message per line. Every tool goes through the same
//! [`crate::api::dispatch`] as the CLI. Two rules are special to this front-end, because what it
//! returns ends up in a conversation with an AI provider:
//!
//! * Secrets are replaced by [`HIDDEN`]; only `reveal_secret` returns one, one at a time.
//! * Items with master-password re-prompt can't be revealed, edited, shared or purged.
//!
//! Stdin belongs to the protocol, so nothing here may prompt: the vault is unlocked by the
//! daemon (`bw-tui unlock --mcp`) or with `BW_PASSWORD`.

use std::io::{BufRead, Write};

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Map, Value};

use crate::agent;
use crate::cli::{unlock_session, Backend, CliCtx};

mod tools;
use tools::{find_tool, tools, validate, Tool};

/// Stands in for a secret that exists but is not shown.
const HIDDEN: &str = "[hidden]";
/// Newest first.
const PROTOCOL_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const LIST_LIMIT: usize = 50;

/// JSON pointers of the secrets in `bw`-style item JSON, with their `reveal_secret` name.
const SECRETS: [(&str, &str); 9] = [
    ("password", "/login/password"),
    ("totp", "/login/totp"),
    ("notes", "/notes"),
    ("card_number", "/card/number"),
    ("card_code", "/card/code"),
    ("ssn", "/identity/ssn"),
    ("passport_number", "/identity/passportNumber"),
    ("license_number", "/identity/licenseNumber"),
    ("ssh_private_key", "/sshKey/privateKey"),
];

#[derive(Debug, Clone, Copy, Default)]
pub struct McpOpts {
    /// Offer only tools that change nothing.
    pub read_only: bool,
    /// Do not offer `reveal_secret`.
    pub hide_secrets: bool,
}

/// Serve MCP on stdin / stdout until stdin closes.
pub async fn run(ctx: CliCtx, opts: McpOpts) -> Result<()> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    // A plain thread: a blocked stdin read must not keep the process alive.
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut server = Server::new(ctx, opts);
    while let Some(line) = rx.recv().await {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = server.handle(&line).await {
            let mut out = std::io::stdout().lock();
            writeln!(out, "{reply}")?;
            out.flush()?;
        }
    }
    if let Some(local) = server.local.take() {
        local.close().await;
    }
    Ok(())
}

struct Server {
    ctx: CliCtx,
    opts: McpOpts,
    /// Session unlocked with `BW_PASSWORD`, kept between calls.
    local: Option<Backend>,
}

impl Server {
    fn new(ctx: CliCtx, opts: McpOpts) -> Self {
        Self {
            ctx,
            opts,
            local: None,
        }
    }

    fn offers(&self, tool: &Tool) -> bool {
        (tool.reads || !self.opts.read_only)
            && !(tool.name == "reveal_secret" && self.opts.hide_secrets)
    }

    /// Answer one message; `None` for notifications.
    async fn handle(&mut self, line: &str) -> Option<Value> {
        let msg: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return Some(rpc_error(Value::Null, -32700, "parse error")),
        };
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            // Responses to requests we never send are ignored; anything else is malformed.
            let is_response = msg.get("result").is_some() || msg.get("error").is_some();
            return (!is_response).then(|| rpc_error(Value::Null, -32600, "invalid request"));
        };
        let id = msg.get("id")?.clone();
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        let result = match method {
            "initialize" => self.initialize(&params),
            "ping" => json!({}),
            "tools/list" => {
                let offered: Vec<Value> = tools()
                    .iter()
                    .filter(|t| self.offers(t))
                    .map(Tool::describe)
                    .collect();
                json!({ "tools": offered })
            }
            "tools/call" => {
                let name = params["name"].as_str().unwrap_or_default();
                let Some(tool) = find_tool(name).filter(|t| self.offers(t)) else {
                    return Some(rpc_error(id, -32602, &format!("unknown tool `{name}`")));
                };
                let args = match params.get("arguments") {
                    None | Some(Value::Null) => json!({}),
                    Some(args) => args.clone(),
                };
                let (text, is_error) = match self.call_tool(tool, args).await {
                    Ok(Value::String(s)) => (s, false),
                    Ok(v) => (serde_json::to_string_pretty(&v).unwrap_or_default(), false),
                    Err(e) => (format!("{e:#}"), true),
                };
                json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
            }
            _ => return Some(rpc_error(id, -32601, &format!("unknown method `{method}`"))),
        };
        Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    }

    fn initialize(&self, params: &Value) -> Value {
        let asked = params["protocolVersion"].as_str().unwrap_or_default();
        let version = PROTOCOL_VERSIONS
            .into_iter()
            .find(|v| *v == asked)
            .unwrap_or(PROTOCOL_VERSIONS[0]);
        json!({
            "protocolVersion": version,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "bw-tui", "version": env!("CARGO_PKG_VERSION") },
            "instructions": "Bitwarden / Vaultwarden password vault. Find items with list_items, \
                then use their id. Secrets show as \"[hidden]\": never write that text back, and \
                reveal a secret only when the user needs the value itself. For a new password \
                use login.generate_password so it never appears in the conversation. Items live \
                in the personal vault (optionally in a folder) or in an organization's \
                collections.",
        })
    }

    // ── Vault access ────────────────────────────────────────────────────────

    /// One vault operation, via the daemon or a `BW_PASSWORD` session.
    async fn vault(&mut self, method: &str, params: Value) -> Result<Value> {
        if agent::is_running(&self.ctx.profile_id).await {
            let token = self
                .ctx
                .session_token
                .clone()
                .or_else(|| agent::read_mcp_token(&self.ctx.profile_id));
            if let Some(token) = token {
                let mut backend = Backend::Agent {
                    profile: self.ctx.profile_id.clone(),
                    token,
                };
                return backend.call(method, params).await;
            }
        }
        if self.local.as_mut().is_some_and(|b| !b.tick()) {
            self.local = None; // auto-locked
        }
        if self.local.is_none() {
            if std::env::var_os("BW_PASSWORD").is_none() {
                bail!("{}", self.locked_message());
            }
            self.local = Some(Backend::Local(unlock_session(&self.ctx).await?));
        }
        match self.local.as_mut() {
            Some(backend) => backend.call(method, params).await,
            None => bail!("{}", self.locked_message()),
        }
    }

    fn locked_message(&self) -> String {
        let profile = if self.ctx.profile_id == self.ctx.registry.active {
            String::new()
        } else {
            format!("--profile {} ", self.ctx.profile_id)
        };
        format!(
            "The vault is locked. Ask the user to run `bw-tui {profile}unlock --mcp` in a \
             terminal (after `bw-tui {profile}lock` if it is already unlocked), then try again."
        )
    }

    async fn call_tool(&mut self, tool: &Tool, args: Value) -> Result<Value> {
        validate(&(tool.schema)(), &args, "")?;
        reject_placeholder(&args)?;
        if tool.name == "status" {
            return Ok(match self.vault("status", Value::Null).await {
                Ok(status) => status,
                Err(e) => json!({ "status": "unavailable", "message": format!("{e:#}") }),
            });
        }
        // Pick up changes made elsewhere; when offline the last known state still answers.
        if tool.name != "sync" {
            self.vault("status", Value::Null).await?;
            let _ = self.vault("sync.changed", Value::Null).await;
        }
        let text = |key: &str| args[key].as_str().unwrap_or_default().to_string();
        match tool.name {
            "sync" => self.vault("sync", Value::Null).await,
            "list_items" => self.list_items(&args).await,
            "get_item" => {
                let item = self.find_item(&text("item")).await?;
                self.present(item).await
            }
            "reveal_secret" => {
                let item = self.find_item(&text("item")).await?;
                reveal(&item, &text("field"))
            }
            "generate_password" => self.vault("generate", generator_params(&args)).await,
            "list_folders" => self.vault("list", json!({ "object": "folders" })).await,
            "list_organizations" => {
                self.vault("list", json!({ "object": "organizations" }))
                    .await
            }
            "list_collections" => {
                self.vault(
                    "list",
                    json!({ "object": "collections", "organization": args["organization"] }),
                )
                .await
            }
            "create_item" => {
                let item = self.item_patch(&args, None).await?;
                let saved = self.vault("item.create", json!({ "item": item })).await?;
                self.present(saved).await
            }
            "update_item" => {
                let current = self.unprotected_item(&text("id")).await?;
                let patch = self.item_patch(&args, Some(&current)).await?;
                let saved = self
                    .vault("item.edit", json!({ "query": args["id"], "item": patch }))
                    .await?;
                self.present(saved).await
            }
            "move_item" => {
                self.exact_item(&text("id")).await?;
                self.vault(
                    "item.move",
                    json!({ "query": args["id"], "folder": args["folder"] }),
                )
                .await
            }
            "share_item" => {
                self.unprotected_item(&text("id")).await?;
                self.vault(
                    "item.share",
                    json!({
                        "query": args["id"],
                        "organization": args["organization"],
                        "collections": args["collections"],
                    }),
                )
                .await
            }
            "set_item_collections" => {
                self.unprotected_item(&text("id")).await?;
                let saved = self
                    .vault(
                        "item.collections",
                        json!({ "query": args["id"], "collections": args["collections"] }),
                    )
                    .await?;
                self.present(saved).await
            }
            "delete_item" => {
                let permanent = args["permanent"] == json!(true);
                if permanent {
                    self.unprotected_item(&text("id")).await?;
                } else {
                    self.exact_item(&text("id")).await?;
                }
                self.vault(
                    "item.delete",
                    json!({ "query": args["id"], "permanent": permanent }),
                )
                .await
            }
            "restore_item" => {
                self.exact_item(&text("id")).await?;
                self.vault("item.restore", json!({ "query": args["id"] }))
                    .await
            }
            "create_folder" => self.vault("folder.create", args).await,
            "rename_folder" => self.vault("folder.edit", renamed(args, "folder")).await,
            "delete_folder" => self.vault("folder.delete", renamed(args, "folder")).await,
            "create_collection" => self.vault("collection.create", args).await,
            "rename_collection" => {
                self.vault("collection.edit", renamed(args, "collection"))
                    .await
            }
            "delete_collection" => {
                self.vault("collection.delete", renamed(args, "collection"))
                    .await
            }
            "create_organization" => self.vault("organization.create", args).await,
            "rename_organization" => {
                self.vault("organization.edit", renamed(args, "organization"))
                    .await
            }
            other => bail!("unknown tool `{other}`"),
        }
    }

    // ── Items ───────────────────────────────────────────────────────────────

    /// Full item (secrets included) by id or name.
    async fn find_item(&mut self, query: &str) -> Result<Value> {
        self.vault("get", json!({ "what": "item", "query": query }))
            .await
    }

    /// Changes need an exact id: a name could match an item the assistant did not mean.
    async fn exact_item(&mut self, id: &str) -> Result<Value> {
        match self.find_item(id).await {
            Ok(item) if item["id"] == *id => Ok(item),
            _ => bail!("no item with id `{id}` — use the id from list_items"),
        }
    }

    async fn unprotected_item(&mut self, id: &str) -> Result<Value> {
        let item = self.exact_item(id).await?;
        check_unprotected(&item)?;
        Ok(item)
    }

    /// Replace ids by names and secrets by a placeholder.
    async fn present(&mut self, item: Value) -> Result<Value> {
        let names = self.place_names().await?;
        Ok(present(item, &names))
    }

    /// Names of all folders, collections and organizations by id.
    async fn place_names(&mut self) -> Result<Map<String, Value>> {
        let mut names = Map::new();
        for object in ["folders", "collections", "organizations"] {
            let list = self.vault("list", json!({ "object": object })).await?;
            for entry in list.as_array().into_iter().flatten() {
                if let Some(id) = entry["id"].as_str() {
                    names.insert(id.to_string(), entry["name"].clone());
                }
            }
        }
        Ok(names)
    }

    async fn list_items(&mut self, args: &Value) -> Result<Value> {
        let mut params = args.clone();
        params["object"] = json!("items");
        let found = self.vault("list", params).await?;
        let names = self.place_names().await?;
        let found = found.as_array().map(Vec::as_slice).unwrap_or_default();
        let number = |key: &str, default: usize| {
            args[key]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(default)
        };
        let items: Vec<Value> = found
            .iter()
            .skip(number("offset", 0))
            .take(number("limit", LIST_LIMIT))
            .map(|item| summary(item, &names))
            .collect();
        Ok(json!({ "total": found.len(), "items": items }))
    }

    /// Turn tool arguments into the item JSON `item.create` / `item.edit` expect.
    async fn item_patch(&mut self, args: &Value, current: Option<&Value>) -> Result<Value> {
        let kind = match current {
            Some(item) => type_name(item),
            None => args["type"].as_str().unwrap_or_default(),
        };
        let mut item = Map::new();
        if current.is_none() {
            item.insert("type".into(), json!(kind));
        }
        for (arg, key) in [
            ("name", "name"),
            ("notes", "notes"),
            ("favorite", "favorite"),
            ("reprompt", "reprompt"),
            ("folder", "folderId"),
            ("organization", "organizationId"),
            ("collections", "collectionIds"),
        ] {
            if let Some(v) = args.get(arg) {
                item.insert(key.into(), v.clone());
            }
        }
        for (arg, owner) in [
            ("login", "login"),
            ("card", "card"),
            ("identity", "identity"),
            ("sshKey", "sshkey"),
        ] {
            let Some(section) = args.get(arg) else {
                continue;
            };
            if owner != kind {
                bail!("`{arg}` does not fit an item of type {kind}");
            }
            item.insert(arg.into(), section.clone());
        }
        if let Some(login) = item.get_mut("login").and_then(Value::as_object_mut) {
            if let Some(uris) = login.get("uris") {
                let uris = merge_uris(uris, current);
                login.insert("uris".into(), uris);
            }
            if login.remove("generate_password") == Some(json!(true)) {
                if login.contains_key("password") {
                    bail!("use either login.password or login.generate_password");
                }
                let password = self.vault("generate", json!({})).await?;
                login.insert("password".into(), password);
            }
        }
        if let Some(fields) = args.get("fields") {
            item.insert("fields".into(), merge_fields(fields, current));
        }
        Ok(Value::Object(item))
    }
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// `{folder: x, ...}` → `{query: x, ...}`, the name the dispatcher uses for "which one".
fn renamed(mut args: Value, key: &str) -> Value {
    if let Some(v) = args.as_object_mut().and_then(|o| o.remove(key)) {
        args["query"] = v;
    }
    args
}

fn generator_params(args: &Value) -> Value {
    let mut params = json!({});
    for (arg, key) in [
        ("length", "length"),
        ("passphrase", "passphrase"),
        ("words", "words"),
        ("symbols", "special"),
    ] {
        if let Some(v) = args.get(arg) {
            params[key] = v.clone();
        }
    }
    params
}

fn type_name(item: &Value) -> &'static str {
    match item["type"].as_u64() {
        Some(1) => "login",
        Some(2) => "note",
        Some(3) => "card",
        Some(4) => "identity",
        Some(5) => "sshkey",
        _ => "unknown",
    }
}

fn is_protected(item: &Value) -> bool {
    item["reprompt"].as_u64().unwrap_or(0) != 0
}

fn check_unprotected(item: &Value) -> Result<()> {
    if is_protected(item) {
        bail!(
            "this item is protected by a master password prompt — the user has to open it in \
             bw-tui themselves"
        );
    }
    Ok(())
}

/// Writing the placeholder back would destroy the real secret.
fn reject_placeholder(v: &Value) -> Result<()> {
    match v {
        Value::String(s) if s.contains(HIDDEN) => bail!(
            "\"{HIDDEN}\" is a placeholder, not a value — leave out what should stay unchanged"
        ),
        Value::Array(a) => a.iter().try_for_each(reject_placeholder),
        Value::Object(o) => o.values().try_for_each(reject_placeholder),
        _ => Ok(()),
    }
}

fn hide(v: &mut Value) {
    if v.as_str().is_some_and(|s| !s.is_empty()) {
        *v = json!(HIDDEN);
    }
}

/// Item as the assistant sees it: names instead of ids, no secrets.
fn present(mut item: Value, names: &Map<String, Value>) -> Value {
    for (_, pointer) in SECRETS {
        if let Some(v) = item.pointer_mut(pointer) {
            hide(v);
        }
    }
    for field in item["fields"].as_array_mut().into_iter().flatten() {
        // 0 text, 2 boolean, 3 linked; everything else counts as hidden.
        if !matches!(field["type"].as_u64(), Some(0 | 2 | 3)) {
            hide(&mut field["value"]);
        }
    }
    let name = |id: &Value| id.as_str().and_then(|id| names.get(id)).cloned();
    let folder = name(&item["folderId"]);
    let organization = name(&item["organizationId"]);
    let collections: Vec<Value> = item["collectionIds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(name)
        .collect();
    item["type"] = json!(type_name(&item));
    item["reprompt"] = json!(is_protected(&item));
    item["folder"] = json!(folder);
    item["organization"] = json!(organization);
    item["collections"] = json!(collections);
    if let Some(o) = item.as_object_mut() {
        o.remove("object");
    }
    item
}

/// One row of `list_items`.
fn summary(item: &Value, names: &Map<String, Value>) -> Value {
    let full = present(item.clone(), names);
    let mut row = Map::new();
    for key in [
        "id",
        "name",
        "type",
        "favorite",
        "folder",
        "organization",
        "collections",
        "revisionDate",
    ] {
        row.insert(key.into(), full[key].clone());
    }
    if let Some(login) = full.get("login") {
        let uris: Vec<&Value> = login["uris"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|u| &u["uri"])
            .collect();
        row.insert("username".into(), login["username"].clone());
        row.insert("uris".into(), json!(uris));
    }
    // Absent beats null in a long list.
    row.retain(|_, v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()));
    Value::Object(row)
}

fn reveal(item: &Value, field: &str) -> Result<Value> {
    check_unprotected(item)?;
    let value = if let Some(name) = field.strip_prefix("custom:") {
        item["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|f| {
                f["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            })
            .map(|f| &f["value"])
    } else {
        let (_, pointer) = SECRETS
            .iter()
            .find(|(name, _)| *name == field)
            .ok_or_else(|| {
                let known: Vec<_> = SECRETS.iter().map(|(name, _)| *name).collect();
                anyhow!(
                    "unknown field `{field}` ({}, custom:<name>)",
                    known.join(", ")
                )
            })?;
        item.pointer(pointer)
    };
    let value = value
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("this item has no {field}"))?;
    if field == "totp" {
        // The current code is what a login needs; the seed would allow codes forever.
        return Ok(json!(vault_session::totp_from_secret(value)?));
    }
    Ok(json!(value))
}

/// Plain addresses → URI objects, keeping the match rule of addresses that stay.
fn merge_uris(uris: &Value, current: Option<&Value>) -> Value {
    let old = current
        .and_then(|c| c.pointer("/login/uris"))
        .and_then(Value::as_array);
    uris.as_array()
        .into_iter()
        .flatten()
        .map(|uri| {
            old.into_iter()
                .flatten()
                .find(|u| u["uri"] == *uri)
                .cloned()
                .unwrap_or_else(|| json!({ "uri": uri, "match": null }))
        })
        .collect()
}

/// Apply field changes by name: a `null` value removes the field, others stay untouched (their
/// hidden values are unknown to the assistant, so it could not send them back).
fn merge_fields(changes: &Value, current: Option<&Value>) -> Value {
    let mut fields: Vec<Value> = current
        .and_then(|c| c["fields"].as_array())
        .cloned()
        .unwrap_or_default();
    for change in changes.as_array().into_iter().flatten() {
        let position = fields.iter().position(|f| f["name"] == change["name"]);
        if change["value"].is_null() {
            if let Some(i) = position {
                fields.remove(i);
            }
            continue;
        }
        let kind = match change["hidden"].as_bool() {
            Some(hidden) => json!(u8::from(hidden)),
            None => position.map_or(json!(0), |i| fields[i]["type"].clone()),
        };
        let field = json!({ "name": change["name"], "value": change["value"], "type": kind });
        match position {
            Some(i) => fields[i] = field,
            None => fields.push(field),
        }
    }
    json!(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(opts: McpOpts) -> (Server, tempfile::TempDir) {
        let root = tempfile::tempdir().unwrap();
        let ctx = CliCtx::load(root.path().to_path_buf(), None, false).unwrap();
        (Server::new(ctx, opts), root)
    }

    async fn ask(server: &mut Server, msg: Value) -> Value {
        server.handle(&msg.to_string()).await.expect("a reply")
    }

    fn login() -> Value {
        json!({
            "id": "1", "type": 1, "name": "Site", "notes": "n", "reprompt": 0,
            "folderId": "f", "organizationId": null, "collectionIds": [],
            "login": { "username": "me", "password": "pw", "totp": null,
                       "uris": [{ "uri": "https://a.example", "match": 3 }] },
            "fields": [
                { "name": "pin", "value": "1234", "type": 1 },
                { "name": "plan", "value": "pro", "type": 0 },
            ],
        })
    }

    #[tokio::test]
    async fn handshake_lists_tools_and_ignores_notifications() {
        let (mut s, _root) = server(McpOpts::default());
        let r = ask(
            &mut s,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": { "protocolVersion": "2025-06-18" } }),
        )
        .await;
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        let note = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        assert!(s.handle(&note.to_string()).await.is_none());
        let r = ask(&mut s, json!({ "id": 2, "method": "tools/list" })).await;
        assert_eq!(
            r["result"]["tools"].as_array().unwrap().len(),
            tools().len()
        );
        assert_eq!(s.handle("{oops").await.unwrap()["error"]["code"], -32700);
        let r = ask(&mut s, json!({ "id": 3, "method": "nope" })).await;
        assert_eq!(r["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn restricted_modes_neither_list_nor_run_tools() {
        let (mut s, _root) = server(McpOpts {
            read_only: true,
            hide_secrets: true,
        });
        let r = ask(&mut s, json!({ "id": 1, "method": "tools/list" })).await;
        let listed = r["result"]["tools"].as_array().unwrap();
        assert!(listed
            .iter()
            .all(|t| t["annotations"]["readOnlyHint"] == true));
        for name in ["create_item", "delete_item", "reveal_secret"] {
            let call = json!({ "id": 2, "method": "tools/call", "params": { "name": name } });
            assert_eq!(ask(&mut s, call).await["error"]["code"], -32602, "{name}");
        }
    }

    #[test]
    fn no_secret_survives_presenting() {
        let names = json!({ "f": "Work" }).as_object().unwrap().clone();
        let mut item = login();
        item["card"] = json!({ "number": "4111", "code": "123" });
        item["identity"] = json!({ "ssn": "s-s", "passportNumber": "p-p", "licenseNumber": "l-l" });
        item["sshKey"] = json!({ "privateKey": "KEY" });
        let shown = present(item, &names);
        let text = shown.to_string();
        for secret in ["pw", "1234", "4111", "123", "s-s", "p-p", "l-l", "KEY"] {
            assert!(!text.contains(&format!("\"{secret}\"")), "{secret} leaked");
        }
        assert_eq!(shown["folder"], "Work");
        assert_eq!(shown["login"]["username"], "me");
        assert!(shown["login"]["totp"].is_null(), "absent stays absent");
        assert_eq!(shown["fields"][1]["value"], "pro");
    }

    #[test]
    fn reveal_respects_the_master_password_prompt() {
        assert_eq!(reveal(&login(), "password").unwrap(), "pw");
        assert_eq!(reveal(&login(), "custom:PIN").unwrap(), "1234");
        assert!(reveal(&login(), "totp").is_err());
        assert!(reveal(&login(), "bogus").is_err());
        let mut item = login();
        item["reprompt"] = json!(1);
        assert!(reveal(&item, "password").is_err());
    }

    #[test]
    fn field_and_uri_changes_keep_the_rest() {
        let changes = json!([
            { "name": "plan", "value": null },
            { "name": "new", "value": "x", "hidden": true },
        ]);
        let fields = merge_fields(&changes, Some(&login()));
        assert_eq!(
            fields,
            json!([
                { "name": "pin", "value": "1234", "type": 1 },
                { "name": "new", "value": "x", "type": 1 },
            ])
        );
        let uris = merge_uris(
            &json!(["https://a.example", "https://b.example"]),
            Some(&login()),
        );
        assert_eq!(uris[0]["match"], 3);
        assert!(uris[1]["match"].is_null());
    }

    #[test]
    fn placeholder_is_never_written_back() {
        assert!(reject_placeholder(&json!({ "login": { "password": HIDDEN } })).is_err());
        assert!(reject_placeholder(&json!({ "login": { "password": "x" } })).is_ok());
    }
}
