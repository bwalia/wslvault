//! PostgreSQL-backed policy store for the WSLVault policy engine.
//!
//! `PgPolicyBackend` implements [`PolicyStoreBackend`] using the
//! `wslvault_storage::policy_store` functions so that the policy-engine can
//! persist and retrieve policy documents from the `shared.policies` table
//! when a `DATABASE_URL` is available at start-up.
//!
//! # Conversion strategy
//!
//! `PolicyDocument` (and its nested `PolicyRule` / `Capability` types) all
//! derive `serde::Serialize` / `serde::Deserialize`, so the round-trip between
//! the domain type and the JSONB `document` column is handled entirely by
//! `serde_json`.
//!
//! Tenant identifiers arrive as plain `&str` from the gRPC layer.  The
//! database layer requires `uuid::Uuid`, so we parse them with
//! `Uuid::parse_str`.  An unparseable string is treated as "no matching
//! tenant" and causes the affected operation to return an empty result rather
//! than an error — matching the silent-failure semantics of the in-memory
//! store for unknown tenants.

use async_trait::async_trait;
use tracing::{error, instrument};
use uuid::Uuid;
use wslvault_core::error::VaultError;

use wslvault_storage::policy_store;
use wslvault_storage::pool::DbPool;

use crate::model::{Capability, PolicyDocument, PolicyRule};
use crate::store::PolicyStoreBackend;

// ---------------------------------------------------------------------------
// PgPolicyBackend
// ---------------------------------------------------------------------------

/// A [`PolicyStoreBackend`] that delegates all persistence to PostgreSQL via
/// the `wslvault_storage::policy_store` module.
///
/// Cloning this struct is cheap: the inner `DbPool` wraps a connection pool
/// and is `Clone`.
#[derive(Clone)]
pub struct PgPolicyBackend {
    pool: DbPool,
}

/// Manual `Debug` implementation because `DbPool` does not derive `Debug`.
/// The pool's internal connection details are omitted for security.
impl std::fmt::Debug for PgPolicyBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgPolicyBackend")
            .field("pool", &"<DbPool>")
            .finish()
    }
}

impl PgPolicyBackend {
    /// Construct a new backend wrapping the provided connection pool.
    pub fn new(pool: DbPool) -> Self {
        Self { pool }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A tenant id that is not a UUID owns no policies; it cannot be written for.
fn parse_tenant_uuid(tenant_id: &str) -> Option<Uuid> {
    Uuid::parse_str(tenant_id).ok()
}

fn invalid_tenant(tenant_id: &str) -> VaultError {
    VaultError::ValidationError {
        field: "tenant_id".into(),
        reason: format!("'{tenant_id}' is not a UUID"),
    }
}

/// Decode one stored document. One this binary cannot decode (a capability
/// added by a newer version during a rolling upgrade or replicated from a
/// newer region, or a damaged row) becomes a policy of the same name that
/// denies everything, for every reader.
///
/// Dropping it instead (what this did) failed open: a caller holding
/// `[default, restrict]`, where `restrict` denies `secret/prod/**`, was
/// evaluated on `default` alone. Holders of the name are denied everything
/// here until the document decodes; other policies are unaffected.
fn decode_or_deny_all(document: &serde_json::Value, name: &str, tenant_id: &str) -> PolicyDocument {
    serde_json::from_value::<PolicyDocument>(document.clone()).unwrap_or_else(|err| {
        error!(
            %tenant_id,
            %name,
            error = %err,
            "stored policy document is unreadable; enforcing it as deny-all"
        );
        PolicyDocument {
            name: name.to_string(),
            rules: vec![PolicyRule {
                paths: vec!["**".into()],
                capabilities: [Capability::Deny].into(),
            }],
            unreadable: true,
        }
    })
}

// ---------------------------------------------------------------------------
// PolicyStoreBackend implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl PolicyStoreBackend for PgPolicyBackend {
    #[instrument(skip(self, document), fields(tenant_id, name = %document.name))]
    async fn put_policy(
        &self,
        tenant_id: &str,
        document: PolicyDocument,
    ) -> Result<(), VaultError> {
        let tenant_uuid = parse_tenant_uuid(tenant_id).ok_or_else(|| invalid_tenant(tenant_id))?;
        let json_doc = serde_json::to_value(&document).map_err(|e| VaultError::Internal {
            reason: format!("failed to serialise policy document: {e}"),
        })?;
        policy_store::put_policy(&self.pool, &tenant_uuid, &document.name, &json_doc).await?;
        Ok(())
    }

    #[instrument(skip(self), fields(tenant_id, name))]
    async fn get_policy(
        &self,
        tenant_id: &str,
        name: &str,
    ) -> Result<Option<PolicyDocument>, VaultError> {
        let Some(tenant_uuid) = parse_tenant_uuid(tenant_id) else {
            return Ok(None);
        };
        Ok(policy_store::get_policy(&self.pool, &tenant_uuid, name)
            .await?
            .map(|stored| decode_or_deny_all(&stored.document, name, tenant_id)))
    }

    #[instrument(skip(self), fields(tenant_id, name))]
    async fn delete_policy(&self, tenant_id: &str, name: &str) -> Result<bool, VaultError> {
        let Some(tenant_uuid) = parse_tenant_uuid(tenant_id) else {
            return Ok(false);
        };
        policy_store::delete_policy(&self.pool, &tenant_uuid, name).await
    }

    #[instrument(skip(self), fields(tenant_id))]
    async fn list_policies(&self, tenant_id: &str) -> Result<Vec<String>, VaultError> {
        let Some(tenant_uuid) = parse_tenant_uuid(tenant_id) else {
            return Ok(Vec::new());
        };
        policy_store::list_policies(&self.pool, &tenant_uuid).await
    }

    #[instrument(skip(self), fields(tenant_id))]
    async fn get_all_for_tenant(&self, tenant_id: &str) -> Result<Vec<PolicyDocument>, VaultError> {
        let Some(tenant_uuid) = parse_tenant_uuid(tenant_id) else {
            return Ok(Vec::new());
        };
        Ok(policy_store::get_all_for_tenant(&self.pool, &tenant_uuid)
            .await?
            .iter()
            .map(|sp| decode_or_deny_all(&sp.document, &sp.name, tenant_id))
            .collect())
    }

    #[instrument(skip(self))]
    async fn get_all(&self) -> Result<Vec<(String, PolicyDocument)>, VaultError> {
        Ok(policy_store::get_all_policies(&self.pool)
            .await?
            .iter()
            .map(|sp| {
                let tenant_id_str = sp.tenant_id.to_string();
                let doc = decode_or_deny_all(&sp.document, &sp.name, &tenant_id_str);
                (tenant_id_str, doc)
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluator::{evaluate, CompiledPolicies};
    use crate::model::PolicyDecision;

    /// A `restrict` policy using a capability this binary doesn't know (as a
    /// newer version or region would write it) must still deny its holders:
    /// dropping it let `default` alone decide, so the deny failed open.
    #[test]
    fn an_undecodable_policy_denies_its_holders_and_nobody_else() {
        let default = serde_json::json!({
            "name": "default",
            "rules": [{ "paths": ["secret/**"], "capabilities": ["read", "write"] }]
        });
        let restrict = serde_json::json!({
            "name": "restrict",
            "rules": [
                { "paths": ["secret/prod/**"], "capabilities": ["deny"] },
                { "paths": ["secret/**"], "capabilities": ["sudo"] }
            ]
        });
        let mut compiled = CompiledPolicies::new();
        for (name, doc) in [("default", &default), ("restrict", &restrict)] {
            let doc = decode_or_deny_all(doc, name, "t");
            compiled.upsert("t".into(), doc.name, doc.rules);
        }
        let check = |policies: &[&str], resource: &str| {
            let policies: Vec<String> = policies.iter().map(|p| p.to_string()).collect();
            evaluate(&compiled, "t", &policies, "read", resource) == PolicyDecision::Allow
        };

        assert!(!check(&["default", "restrict"], "secret/prod/db"));
        assert!(!check(&["default", "restrict"], "secret/dev/db"));
        assert!(!check(&["restrict"], "secret/dev/db"));
        // Holders of other policies are unaffected.
        assert!(check(&["default"], "secret/prod/db"));
    }

    /// Delete on Postgres must report whether it removed anything. It always
    /// answered "not found", so DELETE /v1/policies/:name was a 404 that had
    /// in fact deleted the row.
    #[tokio::test]
    async fn delete_reports_whether_a_policy_was_removed() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("connect to DATABASE_URL");
        let tenant = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'policy test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("policy-test-{tenant}"))
        .execute(pool.inner())
        .await
        .unwrap();

        let store = PgPolicyBackend::new(pool);
        let tid = tenant.to_string();
        let doc = PolicyDocument {
            name: "reader".into(),
            rules: Vec::new(),
            unreadable: false,
        };
        store.put_policy(&tid, doc).await.unwrap();
        assert!(store.get_policy(&tid, "reader").await.unwrap().is_some());

        assert!(store.delete_policy(&tid, "reader").await.unwrap());
        assert!(!store.delete_policy(&tid, "reader").await.unwrap());
        assert!(store.get_policy(&tid, "reader").await.unwrap().is_none());
    }

    /// Every reader of the store sees an undecodable row as deny-all under its
    /// own name: the compile loop (`get_all`), listing and a direct read.
    #[tokio::test]
    async fn every_reader_sees_an_undecodable_policy_as_deny_all() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("connect to DATABASE_URL");
        let tenant = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'policy test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("policy-test-{tenant}"))
        .execute(pool.inner())
        .await
        .expect("insert tenant");
        sqlx::query(
            "INSERT INTO shared.policies (tenant_id, name, document) VALUES ($1, 'restrict', $2)",
        )
        .bind(tenant)
        .bind(serde_json::json!({
            "name": "restrict",
            "rules": [{ "paths": ["secret/**"], "capabilities": ["sudo"] }]
        }))
        .execute(pool.inner())
        .await
        .expect("insert policy");

        let store = PgPolicyBackend::new(pool);
        let tid = tenant.to_string();
        let is_deny_all = |doc: &PolicyDocument| {
            doc.unreadable
                && doc.name == "restrict"
                && doc.rules.len() == 1
                && doc.rules[0].paths == ["**"]
                && doc.rules[0].capabilities == [Capability::Deny].into()
        };

        let all = store.get_all().await.expect("get_all");
        let mine: Vec<_> = all.iter().filter(|(t, _)| *t == tid).collect();
        assert_eq!(mine.len(), 1);
        assert!(is_deny_all(&mine[0].1));

        let listed = store.get_all_for_tenant(&tid).await.expect("list");
        assert_eq!(listed.len(), 1);
        assert!(is_deny_all(&listed[0]));

        let read = store.get_policy(&tid, "restrict").await.expect("get");
        assert!(is_deny_all(&read.expect("policy present")));
    }
}
