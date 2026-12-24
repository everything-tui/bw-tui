//! Creating and managing organizations and their collections.

use reqwest::header::AUTHORIZATION;

use super::VaultClient;
use crate::error::Result;
use crate::models::Collection;
use crate::org_models::{
    CollectionDetails, CollectionRequest, CreateOrganizationRequest, OrganizationDetails,
    OrganizationUpdateRequest,
};

impl VaultClient {
    /// `POST /organizations`. Returns the new organization's details.
    pub async fn create_organization(
        &self,
        req: &CreateOrganizationRequest,
    ) -> Result<OrganizationDetails> {
        let resp = self
            .http
            .post(self.api("/organizations"))
            .header(AUTHORIZATION, self.bearer()?)
            .json(req)
            .send()
            .await?;
        self.json(resp).await
    }

    /// `GET /organizations/{id}` (owners only).
    pub async fn get_organization(&self, id: &str) -> Result<OrganizationDetails> {
        let resp = self
            .http
            .get(self.api(&format!("/organizations/{id}")))
            .header(AUTHORIZATION, self.bearer()?)
            .send()
            .await?;
        self.json(resp).await
    }

    /// `PUT /organizations/{id}` (owners only).
    pub async fn update_organization(
        &self,
        id: &str,
        req: &OrganizationUpdateRequest,
    ) -> Result<()> {
        let resp = self
            .http
            .put(self.api(&format!("/organizations/{id}")))
            .header(AUTHORIZATION, self.bearer()?)
            .json(req)
            .send()
            .await?;
        self.empty(resp).await
    }

    /// `POST /organizations/{org}/collections`; the name is already encrypted.
    pub async fn create_collection(
        &self,
        org_id: &str,
        req: &CollectionRequest,
    ) -> Result<Collection> {
        let resp = self
            .http
            .post(self.api(&format!("/organizations/{org_id}/collections")))
            .header(AUTHORIZATION, self.bearer()?)
            .json(req)
            .send()
            .await?;
        self.json(resp).await
    }

    /// Collection including who has access (`GET /organizations/{org}/collections/{id}/details`).
    pub async fn get_collection_details(
        &self,
        org_id: &str,
        id: &str,
    ) -> Result<CollectionDetails> {
        let resp = self
            .http
            .get(self.api(&format!("/organizations/{org_id}/collections/{id}/details")))
            .header(AUTHORIZATION, self.bearer()?)
            .send()
            .await?;
        self.json(resp).await
    }

    /// `PUT /organizations/{org}/collections/{id}`. The server replaces the access lists with
    /// the ones in `req`, so pass the current ones to keep them.
    pub async fn update_collection(
        &self,
        org_id: &str,
        id: &str,
        req: &CollectionRequest,
    ) -> Result<()> {
        let resp = self
            .http
            .put(self.api(&format!("/organizations/{org_id}/collections/{id}")))
            .header(AUTHORIZATION, self.bearer()?)
            .json(req)
            .send()
            .await?;
        self.empty(resp).await
    }

    /// `DELETE /organizations/{org}/collections/{id}`.
    pub async fn delete_collection(&self, org_id: &str, id: &str) -> Result<()> {
        let resp = self
            .http
            .delete(self.api(&format!("/organizations/{org_id}/collections/{id}")))
            .header(AUTHORIZATION, self.bearer()?)
            .send()
            .await?;
        self.empty(resp).await
    }
}
