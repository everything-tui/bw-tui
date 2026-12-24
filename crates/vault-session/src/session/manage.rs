//! Creating, renaming and deleting organizations and collections.

use base64::Engine;
use vault_api::{
    CollectionAccess, CollectionRequest, CreateOrganizationRequest, OrganizationKeys,
    OrganizationUpdateRequest,
};
use vault_crypto::{
    encrypt_bytes, encrypt_with_key, generate_rsa_keypair, generate_user_key, rsa_encrypt_user_key,
};

use super::Session;
use crate::error::{Result, SessionError};
use crate::models::DecryptedCollection;

pub(super) fn required<'a>(name: &'a str, what: &str) -> Result<&'a str> {
    let name = name.trim();
    if name.is_empty() {
        return Err(SessionError::Other(format!("{what} name is required")));
    }
    Ok(name)
}

fn denied(action: &str) -> SessionError {
    SessionError::Other(format!("your role does not allow you to {action}"))
}

/// Two places with the same name cannot be told apart in the sidebar or picked by name.
pub(super) fn already_exists(what: &str, name: &str) -> SessionError {
    SessionError::Other(format!("a {what} called \"{name}\" already exists"))
}

impl Session {
    /// Create an organization owned by this account, with one first collection.
    /// Returns the organization id.
    pub async fn create_organization(
        &mut self,
        name: &str,
        first_collection: &str,
    ) -> Result<String> {
        self.ensure_online()?;
        let name = required(name, "organization")?;
        let first_collection = required(first_collection, "collection")?;
        let billing_email = self.email.clone().ok_or(SessionError::NotLoggedIn)?;
        let public_key =
            base64::engine::general_purpose::STANDARD.encode(self.account_public_key_der()?);

        let org_key = generate_user_key();
        let rsa = generate_rsa_keypair()?;
        let created = self
            .client
            .create_organization(&CreateOrganizationRequest {
                name: name.to_string(),
                billing_email,
                collection_name: encrypt_with_key(first_collection, &org_key)?,
                key: rsa_encrypt_user_key(&org_key, &public_key)?,
                keys: OrganizationKeys {
                    encrypted_private_key: encrypt_bytes(&rsa.private_key_der, &org_key)?,
                    public_key: rsa.public_key_b64,
                },
                plan_type: 0,
            })
            .await?;
        // bitwarden.com lists memberships in the access token, so get one that has the new org.
        if let Err(e) = self.client.refresh().await {
            tracing::warn!(error = %e, "token refresh after creating an organization failed");
        }
        self.sync().await?;
        Ok(created.id)
    }

    /// Rename an organization (owners only).
    pub async fn rename_organization(&mut self, id: &str, name: &str) -> Result<()> {
        self.ensure_online()?;
        let name = required(name, "organization")?;
        let org = self.organization(id).ok_or(SessionError::NotFound)?;
        if !org.is_owner() {
            return Err(denied("rename this organization (owners only)"));
        }
        let billing_email = self.client.get_organization(id).await?.billing_email;
        self.client
            .update_organization(
                id,
                &OrganizationUpdateRequest {
                    name: name.to_string(),
                    billing_email,
                },
            )
            .await?;
        self.sync().await?;
        Ok(())
    }

    /// Create a collection this account can manage. Returns its id.
    pub async fn create_collection(&mut self, org_id: &str, name: &str) -> Result<String> {
        self.ensure_online()?;
        let name = required(name, "collection")?;
        let org = self.organization(org_id).ok_or(SessionError::NotFound)?;
        if !org.can_create_collections() {
            return Err(denied("create collections in this organization"));
        }
        let users: Vec<_> = org
            .membership_id
            .iter()
            .map(|id| CollectionAccess {
                id: id.clone(),
                read_only: false,
                hide_passwords: false,
                manage: true,
            })
            .collect();
        self.ensure_collection_name_free(org_id, name, None)?;
        let req = CollectionRequest {
            name: self.encrypt_for_org(org_id, name)?,
            external_id: None,
            groups: Vec::new(),
            users,
        };
        let created = self.client.create_collection(org_id, &req).await?;
        self.sync().await?;
        created
            .id
            .ok_or_else(|| SessionError::Other("server returned no collection id".into()))
    }

    /// Rename a collection, keeping who has access to it.
    pub async fn rename_collection(&mut self, id: &str, name: &str) -> Result<()> {
        self.ensure_online()?;
        let name = required(name, "collection")?;
        let org_id = self.managed_collection_org(id, "rename this collection")?;
        self.ensure_collection_name_free(&org_id, name, Some(id))?;
        let encrypted = self.encrypt_for_org(&org_id, name)?;
        let current = self.client.get_collection_details(&org_id, id).await?;
        self.client
            .update_collection(
                &org_id,
                id,
                &CollectionRequest {
                    name: encrypted,
                    external_id: current.external_id,
                    groups: current.groups,
                    users: current.users,
                },
            )
            .await?;
        self.sync().await?;
        Ok(())
    }

    /// Delete a collection. Its items stay in the organization.
    pub async fn delete_collection(&mut self, id: &str) -> Result<()> {
        self.ensure_online()?;
        let org_id = self.managed_collection_org(id, "delete this collection")?;
        self.client.delete_collection(&org_id, id).await?;
        self.sync().await?;
        Ok(())
    }

    /// Whether this account may rename or delete the collection.
    pub fn can_manage_collection(&self, collection: &DecryptedCollection) -> bool {
        collection.manage == Some(true)
            || collection
                .organization_id
                .as_deref()
                .and_then(|id| self.organization(id))
                .is_some_and(|o| o.can_edit_any_collection())
    }

    fn ensure_collection_name_free(
        &self,
        org_id: &str,
        name: &str,
        own_id: Option<&str>,
    ) -> Result<()> {
        let taken = self.collections().iter().any(|c| {
            c.organization_id.as_deref() == Some(org_id)
                && c.name == name
                && Some(c.id.as_str()) != own_id
        });
        if taken {
            return Err(already_exists("collection", name));
        }
        Ok(())
    }

    fn managed_collection_org(&self, id: &str, action: &str) -> Result<String> {
        let collection = self.collection(id).ok_or(SessionError::NotFound)?;
        if !self.can_manage_collection(collection) {
            return Err(denied(action));
        }
        collection
            .organization_id
            .clone()
            .ok_or(SessionError::NotFound)
    }

    fn encrypt_for_org(&self, org_id: &str, text: &str) -> Result<String> {
        let key = self
            .index
            .org_keys
            .get(org_id)
            .ok_or_else(|| SessionError::Other("no key for this organization".into()))?;
        Ok(encrypt_with_key(text, key)?)
    }
}
