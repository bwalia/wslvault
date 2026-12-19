//! Database connection pool management.

use sqlx::postgres::{PgPool, PgPoolOptions};
use wslvault_core::config::DatabaseConfig;
use wslvault_core::VaultError;

/// Wrapper around the sqlx PgPool with WSLVault-specific initialization.
#[derive(Clone)]
pub struct DbPool {
    inner: PgPool,
}

// Manual Debug implementation to avoid leaking connection string details
// (host, credentials) that may be embedded in the PgPool's internal state.
impl std::fmt::Debug for DbPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbPool")
            .field("size", &self.inner.size())
            .finish()
    }
}

/// Options for every service pool. Each new connection sets `app.region_id`
/// from `REGION_ID`, the region the replication triggers stamp on the events
/// they emit (`system.current_region_id()`), which otherwise read 'unknown'.
/// Unset or empty, nothing is set. The value is a bind parameter, never SQL.
pub fn options() -> PgPoolOptions {
    options_for(std::env::var("REGION_ID").ok())
}

/// [`options`] for a given region. An empty one is unset: the triggers'
/// COALESCE replaces only NULL, so '' would be stamped as the region.
fn options_for(region: Option<String>) -> PgPoolOptions {
    let region = region.filter(|r| !r.is_empty());
    PgPoolOptions::new().after_connect(move |conn, _meta| {
        let region = region.clone();
        Box::pin(async move {
            if let Some(region) = region {
                sqlx::query("SELECT set_config('app.region_id', $1, false)")
                    .bind(region)
                    .execute(conn)
                    .await?;
            }
            Ok(())
        })
    })
}

impl DbPool {
    /// Create a new connection pool from the given database configuration.
    pub async fn connect(config: &DatabaseConfig) -> Result<Self, VaultError> {
        if config.url.is_empty() {
            return Err(VaultError::ValidationError {
                field: "database.url".into(),
                reason: "database URL must not be empty".into(),
            });
        }

        let pool = options()
            .max_connections(config.max_connections)
            .min_connections(config.min_connections)
            .acquire_timeout(std::time::Duration::from_secs(config.acquire_timeout_secs))
            .idle_timeout(std::time::Duration::from_secs(config.idle_timeout_secs))
            .max_lifetime(std::time::Duration::from_secs(config.max_lifetime_secs))
            .connect(&config.url)
            .await
            .map_err(|e| VaultError::Database {
                reason: e.to_string(),
            })?;

        tracing::info!(
            max_connections = config.max_connections,
            "database connection pool established"
        );

        Ok(Self { inner: pool })
    }

    /// Wrap an existing sqlx `PgPool` in a `DbPool`.
    ///
    /// Useful when the caller already has a pool (e.g. created via
    /// `PgPoolOptions::new().connect(...)` directly) and needs the `DbPool`
    /// newtype for compatibility with the storage layer.
    pub fn from_pool(pool: PgPool) -> Self {
        Self { inner: pool }
    }

    /// Access the underlying sqlx pool for direct queries.
    pub fn inner(&self) -> &PgPool {
        &self.inner
    }

    /// Check that the database is reachable.
    pub async fn health_check(&self) -> Result<(), VaultError> {
        sqlx::query("SELECT 1")
            .execute(&self.inner)
            .await
            .map_err(|e| VaultError::Database {
                reason: e.to_string(),
            })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The region a pooled connection stamps on trigger events. `None` when
    /// no database is configured.
    async fn stamped(region: Option<&str>) -> Option<String> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let pool = options_for(region.map(str::to_string))
            .max_connections(1)
            .connect(&url)
            .await
            .expect("connect to DATABASE_URL");
        Some(
            sqlx::query_scalar("SELECT system.current_region_id()")
                .fetch_one(&pool)
                .await
                .unwrap(),
        )
    }

    /// A pooled connection carries the region verbatim (it is bound, never
    /// SQL), and nothing when it is unset or empty.
    #[tokio::test]
    async fn a_pooled_connection_carries_the_region() {
        let odd = "eu-west-2'; SELECT 1; --";
        let Some(set) = stamped(Some(odd)).await else {
            return;
        };
        assert_eq!(set, odd);
        assert_eq!(stamped(None).await.unwrap(), "unknown");
        assert_eq!(stamped(Some("")).await.unwrap(), "unknown");
    }
}
