use sqlx::{AnyPool, Executor, any::AnyPoolOptions};

use super::*;
use crate::auth::crypto::PrivateKey;
#[cfg(feature = "postgres")]
use crate::backend::database::sql::{StorageOwner, release_failed_postgres_claim};
use crate::backend::{
    BackendImpl, CacheScope, InstanceMetadata, InstanceSecrets, ProjectionDescriptor,
    StoreStateLifecycle, StoreStateRequest,
};
use crate::entry::Entry;

/// Raw fixture access is separate from the real constructor under test.
struct TestDatabase {
    pool: AnyPool,
    url: String,
    #[cfg(feature = "postgres")]
    schema: Option<String>,
    _directory: Option<tempfile::TempDir>,
}

impl TestDatabase {
    async fn new() -> Option<Self> {
        sqlx::any::install_default_drivers();
        #[cfg(feature = "postgres")]
        if std::env::var("TEST_BACKEND").as_deref() == Ok("postgres") {
            let url = std::env::var("TEST_POSTGRES_URL")
                .unwrap_or_else(|_| "postgres://localhost/eidetica_test".to_string());
            let schema = format!("schema_test_{}", uuid::Uuid::new_v4().simple());
            let pool = AnyPoolOptions::new()
                .max_connections(1)
                .connect(&url)
                .await
                .unwrap();
            // SAFETY: the schema identifier is generated solely from a UUID.
            pool.execute(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
                .await
                .unwrap();
            pool.execute(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}")))
                .await
                .unwrap();
            return Some(Self {
                pool,
                url,
                schema: Some(schema),
                _directory: None,
            });
        }
        #[cfg(feature = "sqlite")]
        if std::env::var("TEST_BACKEND").as_deref() == Ok("sqlite") {
            let directory = tempfile::tempdir().unwrap();
            let url = format!(
                "sqlite:{}?mode=rwc",
                directory.path().join("schema.db").display()
            );
            let pool = AnyPoolOptions::new()
                .max_connections(1)
                .connect(&url)
                .await
                .unwrap();
            return Some(Self {
                pool,
                url,
                #[cfg(feature = "postgres")]
                schema: None,
                _directory: Some(directory),
            });
        }
        None
    }

    async fn open(&self) -> Result<SqlxBackend> {
        #[cfg(feature = "postgres")]
        if let Some(schema) = &self.schema {
            return SqlxBackend::connect_postgres_with_schema(&self.url, Some(schema.clone()))
                .await;
        }
        #[cfg(feature = "sqlite")]
        return SqlxBackend::connect_sqlite(&self.url).await;
        #[cfg(not(feature = "sqlite"))]
        unreachable!("only PostgreSQL fixtures are enabled");
    }

    async fn open_with_policy(
        &self,
        policy: crate::backend::DerivedCachePolicy,
    ) -> Result<SqlxBackend> {
        #[cfg(feature = "postgres")]
        if let Some(schema) = &self.schema {
            return SqlxBackend::connect_postgres_configured(
                &self.url,
                Some(schema.clone()),
                policy,
            )
            .await;
        }
        #[cfg(feature = "sqlite")]
        return SqlxBackend::connect_sqlite_with_cache_policy(&self.url, policy).await;
        #[cfg(not(feature = "sqlite"))]
        unreachable!();
    }

    async fn close_backend(&self, mut backend: SqlxBackend) {
        // Wait for server-side pool locks to be released before reopening.
        #[cfg(feature = "postgres")]
        if let Some(StorageOwner::Postgres { _connection }) = backend._owner.take() {
            release_failed_postgres_claim(backend.pool.take(), _connection.into_inner()).await;
            return;
        }
        if let Some(pool) = backend.derived_pool.take() {
            pool.close().await;
        }
        backend.pool.take().unwrap().close().await;
    }

    async fn cleanup(self) {
        let pool = self.pool;
        #[cfg(feature = "postgres")]
        let pool = if let Some(schema) = &self.schema {
            // Some fixtures close raw access early; dropping a named schema
            // only needs a fresh connection, not its original search_path.
            let pool = if pool.is_closed() {
                AnyPoolOptions::new()
                    .max_connections(1)
                    .connect_lazy(&self.url)
                    .unwrap()
            } else {
                pool
            };
            // SAFETY: the schema identifier is generated solely from a UUID.
            pool.execute(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
                .await
                .unwrap();
            pool
        } else {
            pool
        };
        pool.close().await;
    }

    async fn cache_pool(&self) -> AnyPool {
        #[cfg(feature = "sqlite")]
        if self.url.starts_with("sqlite:") {
            use std::str::FromStr;
            let options = sqlx::sqlite::SqliteConnectOptions::from_str(&self.url).unwrap();
            let mut path = options.get_filename().as_os_str().to_owned();
            path.push(".cache");
            return AnyPoolOptions::new()
                .max_connections(1)
                .connect(&super::super::sqlite_path_url(std::path::Path::new(&path)).unwrap())
                .await
                .unwrap();
        }
        self.pool.clone()
    }

    async fn marker(&self, version: Option<i64>) {
        self.pool.execute(CREATE_TABLES[0]).await.unwrap();
        if let Some(version) = version {
            sqlx::query("INSERT INTO schema_version (version) VALUES ($1)")
                .bind(version)
                .execute(&self.pool)
                .await
                .unwrap();
        }
    }

    async fn versions(&self) -> Vec<(i64,)> {
        sqlx::query_as("SELECT version FROM schema_version ORDER BY version")
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }

    async fn catalog(&self) -> Vec<(String, String)> {
        #[cfg(feature = "postgres")]
        if self.schema.is_some() {
            // Ownership bookkeeping is intentionally performed before schema initialization.
            // Exclude only that existing runtime table and its index, not backend schema DDL.
            return sqlx::query_as(
                "SELECT 'relation:' || c.relname, c.relkind::text
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = current_schema() AND c.relname NOT IN
                     ('_eidetica_storage_owner', '_eidetica_storage_owner_pkey')
                 UNION ALL
                 SELECT 'column:' || table_name || ':' || column_name,
                     data_type || ':' || is_nullable || ':' || COALESCE(column_default, '')
                 FROM information_schema.columns
                 WHERE table_schema = current_schema() AND table_name <> '_eidetica_storage_owner'
                 UNION ALL
                 SELECT 'index:' || indexname, indexdef FROM pg_indexes
                 WHERE schemaname = current_schema() AND tablename <> '_eidetica_storage_owner'
                 UNION ALL
                 SELECT 'constraint:' || c.conname, pg_get_constraintdef(c.oid)
                 FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace
                     JOIN pg_class t ON t.oid = c.conrelid
                 WHERE n.nspname = current_schema()
                     AND t.relname <> '_eidetica_storage_owner'
                 ORDER BY 1, 2",
            )
            .fetch_all(&self.pool)
            .await
            .unwrap();
        }
        sqlx::query_as(
            "SELECT type || ':' || name, COALESCE(sql, '') FROM sqlite_master ORDER BY 1, 2",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    async fn populate(&self, backend: &SqlxBackend) {
        let root = Entry::root_builder()
            .set_subtree_data("data", b"original root".to_vec())
            .build()
            .unwrap();
        let root_id = root.id();
        backend.put(root).await.unwrap();
        let child = Entry::builder(root_id.clone())
            .add_parent(root_id.clone())
            .add_subtree_parent("data", root_id.clone())
            .set_subtree_data("data", b"original child".to_vec())
            .build()
            .unwrap();
        backend.put(child).await.unwrap();
        let signing_key = PrivateKey::generate();
        backend
            .set_instance_metadata(&InstanceMetadata {
                id: signing_key.public_key(),
                users_db: root_id.clone(),
                databases_db: root_id.clone(),
                sync_db: None,
            })
            .await
            .unwrap();
        backend
            .set_instance_secrets(&InstanceSecrets { signing_key })
            .await
            .unwrap();
        let token = backend
            .begin_store_state_staging(StoreStateRequest {
                database: root_id,
                store: "data".to_string(),
                lifecycle: StoreStateLifecycle::Authoritative,
                scope: CacheScope::Shared,
                projection: ProjectionDescriptor {
                    name: "test/opaque".to_string(),
                    version: 0,
                },
                source_key: b"source".to_vec(),
            })
            .await
            .unwrap();
        backend
            .stage_store_state_records(
                &token,
                [(b"key".to_vec(), Some(b"authority".to_vec()))].into(),
            )
            .await
            .unwrap();
        backend.publish_store_state(token).await.unwrap();
    }

    async fn verified_index_rows(&self) -> Vec<(String, String, i64, Vec<u8>)> {
        sqlx::query_as(
            "SELECT tree_id, entry_id, has_index, nearest_parents
             FROM verified_index_parents ORDER BY 1, 2",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    async fn verified_store_tip_rows(&self) -> Vec<(String, String, String)> {
        sqlx::query_as(
            "SELECT tree_id, store_name, entry_id FROM verified_store_tips ORDER BY 1, 2, 3",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    async fn content(&self) -> Content {
        Content {
            entries: sqlx::query_as("SELECT id, tree_id, is_root, verification_status, height, entry_cbor FROM entries ORDER BY id")
                .fetch_all(&self.pool).await.unwrap(),
            tree_parents: sqlx::query_as("SELECT child_id, parent_id FROM tree_parents ORDER BY 1, 2")
                .fetch_all(&self.pool).await.unwrap(),
            subtrees: sqlx::query_as("SELECT tree_id, entry_id, store_name, height, data FROM subtrees ORDER BY 1, 2, 3")
                .fetch_all(&self.pool).await.unwrap(),
            store_parents: sqlx::query_as("SELECT child_id, parent_id, store_name FROM store_parents ORDER BY 1, 2, 3")
                .fetch_all(&self.pool).await.unwrap(),
            tips: sqlx::query_as("SELECT entry_id, tree_id, store_name FROM tips ORDER BY 1, 2, 3")
                .fetch_all(&self.pool).await.unwrap(),
            metadata: sqlx::query_as("SELECT singleton, data FROM instance_metadata")
                .fetch_all(&self.pool).await.unwrap(),
            secrets: sqlx::query_as("SELECT singleton, data FROM instance_secrets")
                .fetch_all(&self.pool).await.unwrap(),
            namespaces: sqlx::query_as("SELECT namespace_id, database_id, store_name, lifecycle, status, scope_user_uuid, projection_name, projection_version, source_key, created_revision FROM store_state_namespaces ORDER BY namespace_id")
                .fetch_all(&self.pool).await.unwrap(),
            records: sqlx::query_as("SELECT namespace_id, record_key, record_value FROM store_state_records ORDER BY 1, 2")
                .fetch_all(&self.pool).await.unwrap(),
        }
    }
}

type EntryRow = (String, String, i64, i64, i64, Vec<u8>);
type SubtreeRow = (String, String, String, i64, Option<Vec<u8>>);
type NamespaceRow = (
    String,
    String,
    String,
    i64,
    i64,
    String,
    String,
    i64,
    Vec<u8>,
    Option<i64>,
);
type RecordRow = (String, Vec<u8>, Option<Vec<u8>>);

#[derive(Debug, PartialEq)]
struct Content {
    entries: Vec<EntryRow>,
    tree_parents: Vec<(String, String)>,
    subtrees: Vec<SubtreeRow>,
    store_parents: Vec<(String, String, String)>,
    tips: Vec<(String, String, String)>,
    metadata: Vec<(i64, String)>,
    secrets: Vec<(i64, String)>,
    namespaces: Vec<NamespaceRow>,
    records: Vec<RecordRow>,
}

async fn assert_future_refused(db: &TestDatabase, result: Result<SqlxBackend>) {
    match result {
        Ok(backend) => {
            db.close_backend(backend).await;
            panic!("a newer SQL schema must be refused");
        }
        Err(error) => {
            assert!(
                matches!(error, crate::Error::Backend(ref inner) if matches!(**inner, BackendError::SqlxError { .. })),
                "expected explicit backend version error, got {error}"
            );
            assert!(
                error.to_string().contains(&format!(
                    "Unsupported SQL schema version {}; supported version is {SCHEMA_VERSION}",
                    SCHEMA_VERSION + 1
                )),
                "unexpected error: {error}"
            );
        }
    }
}

#[tokio::test]
async fn future_schema_refused_before_initialization_ddl() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    db.marker(Some(SCHEMA_VERSION + 1)).await;
    db.pool
        .execute("CREATE TABLE sentinel (value TEXT PRIMARY KEY)")
        .await
        .unwrap();
    db.pool
        .execute("INSERT INTO sentinel (value) VALUES ('untouched')")
        .await
        .unwrap();
    let before = db.catalog().await;
    let result = db.open().await;
    let after = db.catalog().await;
    let sentinel: Vec<(String,)> = sqlx::query_as("SELECT value FROM sentinel")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        before, after,
        "refusal must not add or change tables, columns, constraints or indexes"
    );
    assert_eq!(sentinel, vec![("untouched".to_string(),)]);
    assert_eq!(db.versions().await, vec![(SCHEMA_VERSION + 1,)]);
    assert_future_refused(&db, result).await;
    db.cleanup().await;
}

#[tokio::test]
async fn future_schema_preserves_populated_authoritative_data() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    db.close_backend(backend).await;
    sqlx::query("UPDATE schema_version SET version = $1")
        .bind(SCHEMA_VERSION + 1)
        .execute(&db.pool)
        .await
        .unwrap();
    let catalog = db.catalog().await;
    let content = db.content().await;
    assert_eq!(content.entries.len(), 2);
    assert_eq!(content.metadata.len(), 1);
    assert_eq!(content.secrets.len(), 1);
    assert_eq!(content.records.len(), 1);
    let result = db.open().await;
    assert_eq!(catalog, db.catalog().await);
    assert_eq!(content, db.content().await);
    assert_eq!(db.versions().await, vec![(SCHEMA_VERSION + 1,)]);
    assert_future_refused(&db, result).await;
    db.cleanup().await;
}

#[tokio::test]
async fn fresh_and_current_schema_initialize() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    db.close_backend(backend).await;
    assert_eq!(db.versions().await, vec![(SCHEMA_VERSION,)]);
    let catalog = db.catalog().await;
    let content = db.content().await;
    let reopened = db.open().await.unwrap();
    assert_eq!(catalog, db.catalog().await);
    assert_eq!(content, db.content().await);
    db.close_backend(reopened).await;
    db.cleanup().await;
}

#[tokio::test]
async fn malformed_current_schema_refused_without_repair() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    db.close_backend(backend).await;
    // A current marker with missing tables is corruption, not a migration.
    db.pool
        .execute("DROP TABLE store_state_records")
        .await
        .unwrap();
    db.pool
        .execute("DROP TABLE store_state_namespaces")
        .await
        .unwrap();
    let catalog = db.catalog().await;
    let error = match db.open().await {
        Ok(_) => panic!("malformed v3 accepted"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("Malformed SQL layout"),
        "{error}"
    );
    assert_eq!(catalog, db.catalog().await);

    db.cleanup().await;
}

#[tokio::test]
async fn absent_schema_version_row_initializes() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    db.marker(None).await;
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    assert_eq!(db.versions().await, vec![(SCHEMA_VERSION,)]);
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn lower_schema_version_keeps_unknown_migration_error() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    // v0 is the oldest migratable schema; nothing migrates from below it.
    let unsupported = -1;
    db.marker(Some(unsupported)).await;
    let error = match db.open().await {
        Ok(backend) => {
            db.close_backend(backend).await;
            panic!("no migration from below v0 is implemented");
        }
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains(&format!("Unknown migration path: v{unsupported} to v0")),
        "unexpected error: {error}"
    );
    assert_eq!(db.versions().await, vec![(unsupported,)]);
    db.cleanup().await;
}

include!("mainline_v0.rs");

/// Real mainline DDL, not a current database with its version marker changed.
async fn mainline_fixture(db: &TestDatabase) -> (Entry, Entry, Entry) {
    for statement in MAINLINE_V0.split(';').filter(|s| !s.trim().is_empty()) {
        let statement = statement.replace("BLOB", "BYTEA");
        db.pool
            .execute(sqlx::AssertSqlSafe(statement))
            .await
            .unwrap();
    }
    let root = Entry::root_builder().build().unwrap();
    let parent = Entry::builder(root.id())
        .add_parent(root.id())
        .set_subtree_data("test", b"parent")
        .build()
        .unwrap();
    let child = Entry::builder(root.id())
        .add_parent(parent.id())
        .add_subtree_parent("test", parent.id())
        .set_subtree_data("test", b"child")
        .build()
        .unwrap();
    for (entry, status) in [(&root, 0i64), (&parent, 2), (&child, 0)] {
        sqlx::query("INSERT INTO entries (id, tree_id, is_root, verification_status, height, entry_cbor) VALUES ($1,$2,$3,$4,$5,$6)")
            .bind(entry.id().to_string()).bind(root.id().to_string()).bind(i64::from(entry.is_root()))
            .bind(status).bind(99i64).bind(entry.to_dagcbor().unwrap()).execute(&db.pool).await.unwrap();
        for parent in entry.parents().unwrap() {
            sqlx::query("INSERT INTO tree_parents (child_id, parent_id) VALUES ($1,$2)")
                .bind(entry.id().to_string())
                .bind(parent.to_string())
                .execute(&db.pool)
                .await
                .unwrap();
        }
    }
    (root, parent, child)
}

#[tokio::test]
async fn mainline_migration_repairs_statuses_and_retains_only_tips() {
    use crate::backend::VerificationStatus;
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let (root, parent, child) = mainline_fixture(&db).await;
    let backend = db.open().await.unwrap();
    assert_eq!(db.versions().await, vec![(SCHEMA_VERSION,)]);
    assert_eq!(
        backend.get_verification_status(&child.id()).await.unwrap(),
        VerificationStatus::Unverified
    );
    assert_eq!(
        backend.verified_snapshot(&root.id()).await.unwrap().tips(),
        &[root.id()]
    );
    for entry in [&root, &parent, &child] {
        assert_eq!(&backend.get(&entry.id()).await.unwrap(), entry);
    }
    assert_eq!(
        backend
            .repair_verification(&root.id())
            .await
            .unwrap()
            .demoted,
        0
    );
    for entry in [&parent, &child] {
        backend
            .update_verification_status(&entry.id(), VerificationStatus::Verified)
            .await
            .unwrap();
    }
    let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM verified_tips")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        count, 1,
        "interior Verified entries must have no retained membership rows"
    );
    assert_eq!(
        backend.verified_snapshot(&root.id()).await.unwrap().tips(),
        &[child.id()]
    );
    db.close_backend(backend).await;
    db.cleanup().await;
}

/// Real v0 data survives migration and reopen; only the inconsistent child label
/// changes. PostgreSQL retains both lifecycles; SQLite v4 discards Derived state only.
#[tokio::test]
async fn mainline_migration_preserves_data_metadata_and_store_state() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let (root, parent, child) = mainline_fixture(&db).await;
    let secrets = InstanceSecrets {
        signing_key: PrivateKey::generate(),
    };
    let metadata = InstanceMetadata {
        id: secrets.signing_key.public_key(),
        users_db: root.id(),
        databases_db: root.id(),
        sync_db: Some(root.id()),
    };
    for (statement, data) in [
        (
            "INSERT INTO instance_metadata (singleton, data) VALUES (1, $1)",
            serde_json::to_string(&metadata).unwrap(),
        ),
        (
            "INSERT INTO instance_secrets (singleton, data) VALUES (1, $1)",
            serde_json::to_string(&secrets).unwrap(),
        ),
    ] {
        sqlx::query(statement)
            .bind(data)
            .execute(&db.pool)
            .await
            .unwrap();
    }
    for entry in [&parent, &child] {
        sqlx::query("INSERT INTO subtrees (tree_id, entry_id, store_name, height, data) VALUES ($1, $2, 'test', 99, $3)")
            .bind(root.id().to_string()).bind(entry.id().to_string())
            .bind(entry.data("test").unwrap()).execute(&db.pool).await.unwrap();
    }
    sqlx::query(
        "INSERT INTO store_parents (child_id, parent_id, store_name) VALUES ($1, $2, 'test')",
    )
    .bind(child.id().to_string())
    .bind(parent.id().to_string())
    .execute(&db.pool)
    .await
    .unwrap();
    // A pre-existing terminal rejection is not cleared by format migration.
    sqlx::query("UPDATE entries SET verification_status = $1 WHERE id = $2")
        .bind(crate::backend::VerificationStatus::Failed.as_db_int())
        .bind(parent.id().to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    for store in ["", "test"] {
        sqlx::query("INSERT INTO tips (tree_id, entry_id, store_name) VALUES ($1, $2, $3)")
            .bind(root.id().to_string())
            .bind(child.id().to_string())
            .bind(store)
            .execute(&db.pool)
            .await
            .unwrap();
    }
    let request = StoreStateRequest {
        database: root.id(),
        store: "data".into(),
        lifecycle: StoreStateLifecycle::Derived,
        scope: CacheScope::Shared,
        projection: ProjectionDescriptor {
            name: "eidetica/opaque".into(),
            version: 0,
        },
        source_key: child.id().to_string().into_bytes(),
    };
    sqlx::query(
        "INSERT INTO store_state_namespaces
         (namespace_id, database_id, store_name, lifecycle, status, scope_user_uuid,
          projection_name, projection_version, source_key, created_revision)
         VALUES ('warm-mainline', $1, $2, $3, 1, '', $4, 0, $5, NULL)",
    )
    .bind(root.id().to_string())
    .bind(&request.store)
    .bind(request.lifecycle.as_db_int())
    .bind(&request.projection.name)
    .bind(&request.source_key)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO store_state_records (namespace_id, record_key, record_value)
         VALUES ('warm-mainline', $1, $2)",
    )
    .bind(b"value".to_vec())
    .bind(b"unchanged mainline materialization".to_vec())
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO store_state_namespaces SELECT 'authoritative-mainline', database_id, store_name, $1, status, scope_user_uuid, projection_name, projection_version, source_key, created_revision FROM store_state_namespaces WHERE namespace_id = 'warm-mainline'")
        .bind(StoreStateLifecycle::Authoritative.as_db_int()).execute(&db.pool).await.unwrap();
    sqlx::query("INSERT INTO store_state_records (namespace_id, record_key, record_value) VALUES ('authoritative-mainline', $1, $2)")
        .bind(b"key".to_vec()).bind(b"authoritative mainline record".to_vec())
        .execute(&db.pool).await.unwrap();
    let mut expected = db.content().await;
    assert_eq!(expected.entries.len(), 3);
    assert_eq!(expected.subtrees.len(), 2);
    assert_eq!(expected.tree_parents.len(), 2);
    assert_eq!(expected.store_parents.len(), 1);
    assert_eq!(expected.tips.len(), 2);
    assert_eq!(expected.metadata.len(), 1);
    assert_eq!(expected.secrets.len(), 1);
    assert_eq!(expected.namespaces.len(), 2);
    assert_eq!(expected.records.len(), 2);
    expected
        .entries
        .iter_mut()
        .find(|row| row.0 == child.id().to_string())
        .unwrap()
        .3 = crate::backend::VerificationStatus::Unverified.as_db_int();
    if db.url.starts_with("sqlite:") {
        expected
            .namespaces
            .retain(|row| row.3 == StoreStateLifecycle::Authoritative.as_db_int());
        expected
            .records
            .retain(|row| row.0 == "authoritative-mainline");
    }
    for _ in 0..2 {
        let backend = db.open().await.unwrap();
        assert_eq!(db.versions().await, vec![(SCHEMA_VERSION,)]);
        assert_eq!(
            backend.verified_snapshot(&root.id()).await.unwrap().tips(),
            &[root.id()]
        );
        let view = backend.resolve_store_state(&request).await.unwrap();
        if db.url.starts_with("sqlite:") {
            assert!(view.is_none(), "SQLite migration starts Derived state cold");
            let mut authority = request.clone();
            authority.lifecycle = StoreStateLifecycle::Authoritative;
            let view = backend
                .resolve_store_state(&authority)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(view.namespace_id, "authoritative-mainline");
            assert_eq!(
                backend.store_state_record_get(&view, b"key").await.unwrap(),
                Some(b"authoritative mainline record".to_vec())
            );
        } else {
            let view = view.unwrap();
            assert_eq!(view.namespace_id, "warm-mainline");
            assert_eq!(
                backend
                    .store_state_record_get(&view, b"value")
                    .await
                    .unwrap(),
                Some(b"unchanged mainline materialization".to_vec())
            );
        }
        assert_eq!(db.content().await, expected);
        db.close_backend(backend).await;
    }
    db.cleanup().await;
}

#[tokio::test]
async fn migration_failure_rolls_back_schema_statuses_and_version() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let (_, _, child) = mainline_fixture(&db).await;
    sqlx::query("UPDATE entries SET entry_cbor = $1 WHERE id = $2")
        .bind(b"invalid".to_vec())
        .bind(child.id().to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    let before_catalog = db.catalog().await;
    let before_content = db.content().await;
    assert!(db.open().await.is_err());
    assert_eq!(db.versions().await, vec![(0,)]);
    assert_eq!(db.catalog().await, before_catalog);
    assert_eq!(db.content().await, before_content);
    db.cleanup().await;
}

#[tokio::test]
async fn candidate_prefix_format_is_refused_without_ddl_or_data_changes() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    mainline_fixture(&db).await;
    db.pool
        .execute("CREATE TABLE verified_prefix (tree_id TEXT, entry_id TEXT, is_frontier BIGINT)")
        .await
        .unwrap();
    db.pool
        .execute("UPDATE schema_version SET version = 1")
        .await
        .unwrap();
    let before_catalog = db.catalog().await;
    let before_content = db.content().await;
    let error = match db.open().await {
        Ok(_) => panic!("old candidate must be refused"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("Unsupported prefix-tracking candidate format"),
        "{error}"
    );
    assert_eq!(db.versions().await, vec![(1,)]);
    assert_eq!(db.catalog().await, before_catalog);
    assert_eq!(db.content().await, before_content);
    db.cleanup().await;
}

#[tokio::test]
async fn scoped_v8_is_refused_without_ddl_or_data_changes() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    db.marker(Some(8)).await;
    db.pool
        .execute("CREATE TABLE scoped_draft (value TEXT PRIMARY KEY)")
        .await
        .unwrap();
    db.pool
        .execute("INSERT INTO scoped_draft (value) VALUES ('untouched')")
        .await
        .unwrap();
    let before = db.catalog().await;
    let error = match db.open().await {
        Ok(backend) => {
            db.close_backend(backend).await;
            panic!("reserved v8 must be refused");
        }
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("Unsupported SQL schema version 8"),
        "{error}"
    );
    assert_eq!(db.versions().await, [(8,)]);
    assert_eq!(db.catalog().await, before);
    let rows: Vec<(String,)> = sqlx::query_as("SELECT value FROM scoped_draft")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(rows, [("untouched".to_string(),)]);
    db.cleanup().await;
}

#[tokio::test]
async fn status_and_tip_failure_roll_back_together() {
    use crate::backend::VerificationStatus;
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let (root, parent, child) = mainline_fixture(&db).await;
    let backend = db.open().await.unwrap();
    for entry in [&parent, &child] {
        backend
            .update_verification_status(&entry.id(), VerificationStatus::Verified)
            .await
            .unwrap();
    }
    let next = Entry::builder(root.id())
        .add_parent(child.id())
        .set_subtree_data("test", b"next")
        .build()
        .unwrap();
    backend.put(next.clone()).await.unwrap();
    if backend.is_sqlite() {
        db.pool.execute("CREATE TRIGGER fail_tip BEFORE INSERT ON verified_tips BEGIN SELECT RAISE(ABORT, 'injected tip failure'); END").await.unwrap();
    } else {
        db.pool.execute("CREATE FUNCTION fail_tip() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected tip failure'; END $$").await.unwrap();
        db.pool.execute("CREATE TRIGGER fail_tip BEFORE INSERT ON verified_tips FOR EACH ROW EXECUTE FUNCTION fail_tip()").await.unwrap();
    }
    let before = db.content().await;
    let index_rows = db.verified_index_rows().await;
    let store_rows = db.verified_store_tip_rows().await;
    let tips = backend.verified_snapshot(&root.id()).await.unwrap();
    assert!(
        backend
            .update_verification_status(&parent.id(), VerificationStatus::Unverified)
            .await
            .is_err()
    );
    assert_eq!(db.content().await, before);
    assert_eq!(backend.verified_snapshot(&root.id()).await.unwrap(), tips);
    assert_eq!(db.verified_index_rows().await, index_rows);
    assert!(
        backend
            .update_verification_status(&next.id(), VerificationStatus::Verified)
            .await
            .is_err()
    );
    assert_eq!(db.content().await, before);
    assert_eq!(backend.verified_snapshot(&root.id()).await.unwrap(), tips);
    assert_eq!(db.verified_index_rows().await, index_rows);
    assert_eq!(db.verified_store_tip_rows().await, store_rows);
    assert!(backend.repair_verification(&root.id()).await.is_err());
    assert_eq!(db.verified_store_tip_rows().await, store_rows);
    assert_eq!(db.content().await, before);
    assert_eq!(backend.verified_snapshot(&root.id()).await.unwrap(), tips);
    assert_eq!(db.verified_index_rows().await, index_rows);
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn verified_index_parents_follow_main_edges_and_repair() {
    use crate::{backend::VerificationStatus, constants::INDEX};
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    let root = Entry::root_builder()
        .set_subtree_data(INDEX, b"root")
        .build()
        .unwrap();
    let tree = root.id();
    let left = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .set_subtree_data(INDEX, b"left")
        .build()
        .unwrap();
    let right = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        // Merely participating in the INDEX Store does not touch its data.
        .add_subtree_parent(INDEX, tree.clone())
        .build()
        .unwrap();
    assert!(right.in_subtree(INDEX) && right.data(INDEX).is_err());
    let left_child = Entry::builder(tree.clone())
        .add_parent(left.id())
        .build()
        .unwrap();
    let merge = Entry::builder(tree.clone())
        .add_parent(left.id())
        .add_parent(left_child.id())
        .add_parent(right.id())
        .set_subtree_data(INDEX, b"merge")
        .build()
        .unwrap();
    for entry in [&root, &left, &right, &left_child, &merge] {
        backend.put(entry.clone()).await.unwrap();
        assert_eq!(
            backend
                .verified_index_parents(&tree, &entry.id())
                .await
                .unwrap(),
            None
        );
        backend
            .update_verification_status(&entry.id(), VerificationStatus::Verified)
            .await
            .unwrap();
    }
    let mut nearest = vec![tree.clone(), left.id()];
    nearest.sort();
    for (id, expected) in [
        (tree.clone(), vec![]),
        (left.id(), vec![tree.clone()]),
        (right.id(), vec![tree.clone()]),
        (left_child.id(), vec![left.id()]),
        (merge.id(), nearest.clone()),
    ] {
        assert_eq!(
            backend.verified_index_parents(&tree, &id).await.unwrap(),
            Some(expected)
        );
    }
    assert_eq!(
        backend
            .verified_index_parents(&left.id(), &merge.id())
            .await
            .unwrap(),
        None
    );
    db.close_backend(backend).await;

    // An absent row is not an empty set, and an ordinary reopen never fills it.
    sqlx::query("DELETE FROM verified_index_parents WHERE entry_id = $1")
        .bind(merge.id().to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    let backend = db.open().await.unwrap();
    assert_eq!(
        backend
            .verified_index_parents(&tree, &merge.id())
            .await
            .unwrap(),
        None
    );
    let child = Entry::builder(tree.clone())
        .add_parent(merge.id())
        .build()
        .unwrap();
    backend.put(child.clone()).await.unwrap();
    assert!(
        backend
            .update_verification_status(&child.id(), VerificationStatus::Verified)
            .await
            .is_err()
    );
    assert_eq!(
        backend.get_verification_status(&child.id()).await.unwrap(),
        VerificationStatus::Unverified
    );
    assert_eq!(backend.repair_verification(&tree).await.unwrap().demoted, 0);
    assert_eq!(
        backend
            .verified_index_parents(&tree, &merge.id())
            .await
            .unwrap(),
        Some(nearest)
    );
    backend
        .update_verification_status(&child.id(), VerificationStatus::Verified)
        .await
        .unwrap();
    assert_eq!(
        backend
            .verified_index_parents(&tree, &child.id())
            .await
            .unwrap(),
        Some(vec![merge.id()])
    );
    backend
        .update_verification_status(&left.id(), VerificationStatus::Failed)
        .await
        .unwrap();
    for id in [left.id(), left_child.id(), merge.id(), child.id()] {
        assert_eq!(
            backend.verified_index_parents(&tree, &id).await.unwrap(),
            None
        );
    }
    assert_eq!(
        backend
            .verified_index_parents(&tree, &right.id())
            .await
            .unwrap(),
        Some(vec![tree.clone()])
    );
    backend.reset_local_verification().await.unwrap();
    assert_eq!(
        backend.verified_index_parents(&tree, &tree).await.unwrap(),
        None
    );
    assert!(db.verified_index_rows().await.is_empty());
    assert!(db.verified_store_tip_rows().await.is_empty());
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn v6_backfills_verified_index_parents_for_the_verified_prefix_only() {
    use crate::{backend::VerificationStatus, constants::INDEX, entry::ID};
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    let root = Entry::root_builder()
        .set_subtree_data(INDEX, b"root")
        .build()
        .unwrap();
    let tree = root.id();
    let child = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .build()
        .unwrap();
    let orphan = Entry::builder(tree.clone())
        .add_parent(ID::from_bytes(b"absent main parent"))
        .set_subtree_data(INDEX, b"orphan")
        .build()
        .unwrap();
    let descendant = Entry::builder(tree.clone())
        .add_parent(child.id())
        .add_parent(orphan.id())
        .build()
        .unwrap();
    for entry in [&root, &child, &orphan, &descendant] {
        backend.put(entry.clone()).await.unwrap();
    }
    for id in [&tree, &child.id()] {
        backend
            .update_verification_status(id, VerificationStatus::Verified)
            .await
            .unwrap();
    }
    db.close_backend(backend).await;

    db.pool.execute("DROP TABLE blob_pins").await.unwrap();
    db.pool.execute("DROP TABLE blobs").await.unwrap();
    db.pool
        .execute("DROP TABLE verified_index_parents")
        .await
        .unwrap();
    db.pool
        .execute("UPDATE schema_version SET version = 6")
        .await
        .unwrap();
    let before = db.content().await;
    let backend = db.open().await.unwrap();
    assert_eq!(db.versions().await, [(SCHEMA_VERSION,)]);
    assert_eq!(db.content().await, before);
    assert_eq!(
        backend.verified_index_parents(&tree, &tree).await.unwrap(),
        Some(vec![])
    );
    assert_eq!(
        backend
            .verified_index_parents(&tree, &child.id())
            .await
            .unwrap(),
        Some(vec![tree.clone()])
    );
    for id in [orphan.id(), descendant.id()] {
        assert_eq!(
            backend.verified_index_parents(&tree, &id).await.unwrap(),
            None
        );
    }
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn v7_backfills_verified_store_tips_and_preserves_history_on_reopen() {
    use crate::backend::VerificationStatus;

    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    let root = Entry::root_builder()
        .set_subtree_data("alpha", b"alpha root")
        .set_subtree_data("beta", b"beta root")
        .build()
        .unwrap();
    let tree = root.id();
    let accepted = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .add_subtree_parent("alpha", tree.clone())
        .set_subtree_data("alpha", b"accepted")
        .build()
        .unwrap();
    let pending = Entry::builder(tree.clone())
        .add_parent(accepted.id())
        .add_subtree_parent("alpha", accepted.id())
        .set_subtree_data("alpha", b"pending")
        .build()
        .unwrap();
    let failed = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .add_subtree_parent("beta", tree.clone())
        .set_subtree_data("beta", b"failed")
        .build()
        .unwrap();
    let other = Entry::root_builder()
        .set_subtree_data("alpha", b"independent tree")
        .build()
        .unwrap();
    for (entry, status) in [
        (&root, VerificationStatus::Verified),
        (&accepted, VerificationStatus::Verified),
        (&pending, VerificationStatus::Unverified),
        (&failed, VerificationStatus::Failed),
        (&other, VerificationStatus::Verified),
    ] {
        backend.put(entry.clone()).await.unwrap();
        backend
            .update_verification_status(&entry.id(), status)
            .await
            .unwrap();
    }
    db.close_backend(backend).await;
    db.pool
        .execute("UPDATE schema_version SET version = 7")
        .await
        .unwrap();
    db.pool.execute("DROP TABLE blob_pins").await.unwrap();
    db.pool.execute("DROP TABLE blobs").await.unwrap();
    // A pre-existing cache is not a source of truth. Include stale rows for a
    // current tree and for a tree migration will never visit.
    db.pool
        .execute("DELETE FROM verified_store_tips")
        .await
        .unwrap();
    sqlx::query("INSERT INTO verified_store_tips VALUES ($1, 'alpha', $2), ($3, 'alpha', $3)")
        .bind(tree.to_string())
        .bind(pending.id().to_string())
        .bind(ID::from_bytes(b"absent tree").to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    let before = db.content().await;
    let index_before = db.verified_index_rows().await;
    let mut expected = vec![
        (
            tree.to_string(),
            crate::constants::ROOT.to_string(),
            tree.to_string(),
        ),
        (
            other.id().to_string(),
            crate::constants::ROOT.to_string(),
            other.id().to_string(),
        ),
        (
            tree.to_string(),
            "alpha".to_string(),
            accepted.id().to_string(),
        ),
        (tree.to_string(), "beta".to_string(), tree.to_string()),
        (
            other.id().to_string(),
            "alpha".to_string(),
            other.id().to_string(),
        ),
    ];
    expected.sort();
    for _ in 0..2 {
        let backend = db.open().await.unwrap();
        assert_eq!(db.versions().await, [(SCHEMA_VERSION,)]);
        assert_eq!(db.verified_store_tip_rows().await, expected);
        assert_eq!(db.content().await, before);
        assert_eq!(db.verified_index_rows().await, index_before);
        assert_eq!(
            backend.verified_snapshot(&tree).await.unwrap().tips(),
            &[accepted.id()]
        );
        db.close_backend(backend).await;
    }
    // At the current version, reopen must not scan/rebuild the retained frontier.
    db.pool
        .execute("DELETE FROM verified_store_tips")
        .await
        .unwrap();
    let backend = db.open().await.unwrap();
    assert!(db.verified_store_tip_rows().await.is_empty());
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn v7_inconsistent_verified_prefix_rolls_back_v9_migration() {
    use crate::backend::VerificationStatus;

    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    let ids: Vec<(String,)> = sqlx::query_as("SELECT id FROM entries ORDER BY is_root DESC")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    for (id,) in ids {
        backend
            .update_verification_status(&ID::parse(&id).unwrap(), VerificationStatus::Verified)
            .await
            .unwrap();
    }
    db.close_backend(backend).await;
    db.pool
        .execute("DROP TABLE verified_store_tips")
        .await
        .unwrap();
    db.pool
        .execute("UPDATE schema_version SET version = 7")
        .await
        .unwrap();
    db.pool.execute("DROP TABLE blob_pins").await.unwrap();
    db.pool.execute("DROP TABLE blobs").await.unwrap();
    // A Verified child with an Unverified root cannot be backfilled and must
    // not be demoted as a side effect of upgrading the schema.
    sqlx::query("UPDATE entries SET verification_status = $1 WHERE is_root = 1")
        .bind(VerificationStatus::Unverified.as_db_int())
        .execute(&db.pool)
        .await
        .unwrap();
    let catalog = db.catalog().await;
    let content = db.content().await;
    match db.open().await {
        Ok(backend) => {
            db.close_backend(backend).await;
            panic!("inconsistent verified prefix must not migrate");
        }
        Err(crate::Error::Backend(_)) => {}
        Err(error) => panic!("expected a backend integrity error, got {error}"),
    }
    assert_eq!(db.versions().await, [(7,)]);
    assert_eq!(db.catalog().await, catalog);
    assert_eq!(db.content().await, content);

    // Prove the same fixture is migratable once the inconsistent label is fixed.
    sqlx::query("UPDATE entries SET verification_status = $1 WHERE is_root = 1")
        .bind(VerificationStatus::Verified.as_db_int())
        .execute(&db.pool)
        .await
        .unwrap();
    let backend = db.open().await.unwrap();
    assert_eq!(db.versions().await, [(SCHEMA_VERSION,)]);
    assert_eq!(db.verified_store_tip_rows().await.len(), 2); // _root and data
    db.close_backend(backend).await;
    db.cleanup().await;
}

include!("parent_v2.rs");

/// Literal verification-only DDL and rows, never a cache database downgraded
/// by dropping columns or editing its version marker.
async fn parent_v2_fixture(db: &TestDatabase) -> StoreStateRequest {
    for statement in PARENT_V2 {
        db.pool
            .execute(sqlx::AssertSqlSafe(statement.replace("BLOB", "BYTEA")))
            .await
            .unwrap();
    }
    verification_fixture_rows(db).await
}

async fn verification_fixture_rows(db: &TestDatabase) -> StoreStateRequest {
    use crate::backend::VerificationStatus;
    let root = Entry::root_builder().build().unwrap();
    let child = Entry::builder(root.id())
        .add_parent(root.id())
        .set_subtree_data("data", b"verified")
        .build()
        .unwrap();
    let failed = Entry::builder(root.id())
        .add_parent(root.id())
        .set_subtree_data("data", b"failed")
        .build()
        .unwrap();
    let pending = Entry::builder(root.id())
        .add_parent(child.id())
        .set_subtree_data("data", b"pending")
        .build()
        .unwrap();
    for (entry, status) in [
        (&root, VerificationStatus::Verified),
        (&child, VerificationStatus::Verified),
        (&failed, VerificationStatus::Failed),
        (&pending, VerificationStatus::Unverified),
    ] {
        sqlx::query("INSERT INTO entries (id, tree_id, is_root, verification_status, height, entry_cbor) VALUES ($1,$2,$3,$4,$5,$6)")
            .bind(entry.id().to_string()).bind(root.id().to_string()).bind(i64::from(entry.is_root()))
            .bind(status.as_db_int()).bind(i64::from(!entry.is_root())).bind(entry.to_dagcbor().unwrap())
            .execute(&db.pool).await.unwrap();
        for parent in entry.parents().unwrap() {
            sqlx::query("INSERT INTO tree_parents (child_id, parent_id) VALUES ($1,$2)")
                .bind(entry.id().to_string())
                .bind(parent.to_string())
                .execute(&db.pool)
                .await
                .unwrap();
        }
    }
    for entry in [&failed, &pending] {
        sqlx::query("INSERT INTO tips (entry_id, tree_id, store_name) VALUES ($1,$2,'')")
            .bind(entry.id().to_string())
            .bind(root.id().to_string())
            .execute(&db.pool)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO verified_tips (tree_id, entry_id) VALUES ($1,$2)")
        .bind(root.id().to_string())
        .bind(child.id().to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    let request = StoreStateRequest {
        database: root.id(),
        store: "data".into(),
        lifecycle: StoreStateLifecycle::Derived,
        scope: CacheScope::Shared,
        projection: ProjectionDescriptor {
            name: "eidetica/opaque".into(),
            version: 0,
        },
        source_key: child.id().to_string().into_bytes(),
    };
    for (id, lifecycle, status) in [
        ("warm-parent", StoreStateLifecycle::Derived, 1i64),
        ("authority-parent", StoreStateLifecycle::Authoritative, 1),
        ("unlinked-parent", StoreStateLifecycle::Derived, 2),
    ] {
        sqlx::query("INSERT INTO store_state_namespaces (namespace_id, database_id, store_name, lifecycle, status, scope_user_uuid, projection_name, projection_version, source_key, created_revision) VALUES ($1,$2,$3,$4,$5,'',$6,0,$7,NULL)")
            .bind(id).bind(root.id().to_string()).bind(&request.store).bind(lifecycle.as_db_int())
            .bind(status).bind(&request.projection.name).bind(&request.source_key)
            .execute(&db.pool).await.unwrap();
        sqlx::query("INSERT INTO store_state_records (namespace_id, record_key, record_value) VALUES ($1,$2,$3)")
            .bind(id).bind(b"v".to_vec()).bind(b"parent bytes".to_vec())
            .execute(&db.pool).await.unwrap();
    }
    request
}

#[tokio::test]
async fn parent_v2_cache_upgrade_preserves_state_without_verification_repair() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let request = parent_v2_fixture(&db).await;
    let mut before = db.content().await;
    // Exclusive startup reclaims old derived reader generations, never authority.
    before.namespaces.retain(|row| row.0 != "unlinked-parent");
    before.records.retain(|row| row.0 != "unlinked-parent");
    if db.url.starts_with("sqlite:") {
        before
            .namespaces
            .retain(|row| row.3 == StoreStateLifecycle::Authoritative.as_db_int());
        before.records.retain(|row| row.0 == "authority-parent");
    }
    let tips: Vec<(String, String)> =
        sqlx::query_as("SELECT tree_id, entry_id FROM verified_tips ORDER BY 1, 2")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    // A repair always deletes/reinserts retained tips, even with zero demotions.
    // Reject all such writes, so unchanged final contents cannot hide a repair.
    if db.url.starts_with("sqlite:") {
        db.pool.execute("CREATE TRIGGER forbid_repair BEFORE DELETE ON verified_tips BEGIN SELECT RAISE(ABORT, 'verification repair during cache upgrade'); END").await.unwrap();
    } else {
        db.pool.execute("CREATE FUNCTION forbid_repair() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'verification repair during cache upgrade'; END $$").await.unwrap();
        db.pool.execute("CREATE TRIGGER forbid_repair BEFORE DELETE ON verified_tips FOR EACH ROW EXECUTE FUNCTION forbid_repair()").await.unwrap();
    }
    for _ in 0..2 {
        let backend = db.open().await.unwrap();
        assert_eq!(db.versions().await, vec![(SCHEMA_VERSION,)]);
        assert_eq!(
            db.content().await,
            before,
            "upgrade/reopen must preserve all pre-cache columns and bytes"
        );
        let after_tips: Vec<(String, String)> =
            sqlx::query_as("SELECT tree_id, entry_id FROM verified_tips ORDER BY 1, 2")
                .fetch_all(&db.pool)
                .await
                .unwrap();
        assert_eq!(after_tips, tips);
        assert_eq!(
            backend
                .verified_snapshot(&request.database)
                .await
                .unwrap()
                .tips(),
            &[crate::entry::ID::parse(&tips[0].1).unwrap()]
        );
        let sizes: Vec<(String, i64, i64)> = sqlx::query_as("SELECT namespace_id, size_bytes, last_access_tick FROM store_state_namespaces ORDER BY 1")
            .fetch_all(&db.pool).await.unwrap();
        assert_eq!(
            sizes.len(),
            if db.url.starts_with("sqlite:") { 1 } else { 2 }
        );
        for (_, size, tick) in sizes {
            assert_eq!(size, 1 + 12, "backfill includes key and value bytes");
            assert_eq!(
                tick, 0,
                "legacy recency starts cold; reads do not persist each hit"
            );
        }
        let view = backend.resolve_store_state(&request).await.unwrap();
        if db.url.starts_with("sqlite:") {
            assert!(view.is_none(), "SQLite v4 migration discards Derived rows");
        } else {
            let view = view.expect("PostgreSQL old-key record remains warm");
            assert_eq!(view.namespace_id, "warm-parent");
            assert_eq!(
                backend.store_state_record_get(&view, b"v").await.unwrap(),
                Some(b"parent bytes".to_vec())
            );
        }
        // New Snapshot keys miss normally; the upgrade did not delete old data.
        let mut new_request = request.clone();
        new_request.source_key =
            crate::Snapshot::from([crate::entry::ID::parse(&tips[0].1).unwrap()]).cache_key_bytes();
        assert!(
            backend
                .resolve_store_state(&new_request)
                .await
                .unwrap()
                .is_none()
        );
        db.close_backend(backend).await;
    }
    db.cleanup().await;
}

#[tokio::test]
async fn parent_v2_cache_backfill_failure_rolls_back_columns_and_data() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    parent_v2_fixture(&db).await;
    if db.url.starts_with("sqlite:") {
        db.pool.execute("CREATE TRIGGER fail_backfill BEFORE UPDATE ON store_state_namespaces BEGIN SELECT RAISE(ABORT, 'injected cache backfill failure'); END").await.unwrap();
    } else {
        db.pool.execute("CREATE FUNCTION fail_backfill() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected cache backfill failure'; END $$").await.unwrap();
        db.pool.execute("CREATE TRIGGER fail_backfill BEFORE UPDATE ON store_state_namespaces FOR EACH ROW EXECUTE FUNCTION fail_backfill()").await.unwrap();
    }
    let catalog = db.catalog().await;
    let content = db.content().await;
    let tips: Vec<(String, String)> =
        sqlx::query_as("SELECT tree_id, entry_id FROM verified_tips ORDER BY 1, 2")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    let error = match db.open().await {
        Ok(backend) => {
            db.close_backend(backend).await;
            panic!("injected backfill must fail");
        }
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("Failed to backfill Store-state sizes"),
        "{error}"
    );
    assert_eq!(db.catalog().await, catalog);
    assert_eq!(db.content().await, content);
    assert_eq!(db.versions().await, vec![(2,)]);
    let after_tips: Vec<(String, String)> =
        sqlx::query_as("SELECT tree_id, entry_id FROM verified_tips ORDER BY 1, 2")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(after_tips, tips);
    db.cleanup().await;
}

#[tokio::test]
async fn v2_existing_accounting_preserves_ticks_and_current_never_backfills() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let request = parent_v2_fixture(&db).await;
    db.pool
        .execute(
            "ALTER TABLE store_state_namespaces ADD COLUMN size_bytes BIGINT NOT NULL DEFAULT 0",
        )
        .await
        .unwrap();
    db.pool.execute("ALTER TABLE store_state_namespaces ADD COLUMN last_access_tick BIGINT NOT NULL DEFAULT 0").await.unwrap();
    db.pool
        .execute("UPDATE store_state_namespaces SET size_bytes = 13, last_access_tick = 9000")
        .await
        .unwrap();
    for _ in 0..2 {
        let backend = db.open().await.unwrap();
        assert_eq!(db.versions().await, vec![(SCHEMA_VERSION,)]);
        assert_eq!(
            backend.cache_recency.lock().unwrap().now(),
            if backend.is_sqlite() { 0 } else { 9000 }
        );
        let ticks: Vec<(i64,)> =
            sqlx::query_as("SELECT last_access_tick FROM store_state_namespaces")
                .fetch_all(&db.pool)
                .await
                .unwrap();
        assert_eq!(
            ticks,
            if backend.is_sqlite() {
                vec![(9000,)]
            } else {
                vec![(9000,), (9000,)]
            }
        );
        db.close_backend(backend).await;
    }
    // A valid empty cached namespace makes the old recurring size=0 backfill
    // observable. Ordinary current open may not issue that UPDATE at all.
    let backend = db.open().await.unwrap();
    let mut empty = request;
    empty.store = "empty".into();
    let token = backend
        .begin_store_state_staging(empty.clone())
        .await
        .unwrap();
    let view = backend.publish_store_state(token).await.unwrap();
    let (tick,): (i64,) = sqlx::query_as(
        "SELECT last_access_tick FROM store_state_namespaces WHERE namespace_id = $1",
    )
    .bind(&view.namespace_id)
    .fetch_one(backend.cache_pool())
    .await
    .unwrap();
    assert!(
        tick > if backend.is_sqlite() { 0 } else { 9000 },
        "reopen clock must advance beyond persisted hits"
    );
    db.close_backend(backend).await;
    if db.url.starts_with("sqlite:") {
        db.pool.execute("CREATE TRIGGER forbid_backfill BEFORE UPDATE ON store_state_namespaces BEGIN SELECT RAISE(ABORT, 'recurring backfill'); END").await.unwrap();
    } else {
        db.pool.execute("CREATE FUNCTION forbid_backfill() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'recurring backfill'; END $$").await.unwrap();
        db.pool.execute("CREATE TRIGGER forbid_backfill BEFORE UPDATE ON store_state_namespaces FOR EACH ROW EXECUTE FUNCTION forbid_backfill()").await.unwrap();
    }
    let backend = db.open().await.unwrap();
    assert!(backend.resolve_store_state(&empty).await.unwrap().is_some());
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn startup_reclaims_abandoned_generations_and_enforces_lowered_budget() {
    use crate::backend::DerivedCachePolicy;
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    let mut request = StoreStateRequest {
        database: crate::entry::ID::from_bytes("startup-db"),
        store: "retired".into(),
        lifecycle: StoreStateLifecycle::Derived,
        scope: CacheScope::Shared,
        projection: ProjectionDescriptor {
            name: "test/startup".into(),
            version: 1,
        },
        source_key: vec![1],
    };
    let token = backend
        .begin_store_state_staging(request.clone())
        .await
        .unwrap();
    backend.publish_store_state(token).await.unwrap();
    backend.clear_derived_store_state().await.unwrap();
    for store in ["cold", "hot"] {
        request.store = store.into();
        let token = backend
            .begin_store_state_staging(request.clone())
            .await
            .unwrap();
        backend
            .stage_store_state_records(&token, [(b"k".to_vec(), Some(b"v".to_vec()))].into())
            .await
            .unwrap();
        backend.publish_store_state(token).await.unwrap();
    }
    request.store = "abandoned".into();
    backend
        .begin_store_state_staging(request.clone())
        .await
        .unwrap();
    let before = db.content().await;
    db.close_backend(backend).await;
    let policy = DerivedCachePolicy {
        max_namespaces: 1,
        max_bytes: 2,
    };
    let backend = db.open_with_policy(policy).await.unwrap();
    assert_eq!(backend.cache_policy(), policy);
    let rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT store_name, status, size_bytes FROM store_state_namespaces WHERE lifecycle = 0",
    )
    .fetch_all(backend.cache_pool())
    .await
    .unwrap();
    assert_eq!(rows, vec![("hot".into(), 1, 2)]);
    let (staging,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM store_state_namespaces WHERE lifecycle = 2")
            .fetch_one(backend.cache_pool())
            .await
            .unwrap();
    assert_eq!(staging, 0);
    let after = db.content().await;
    assert_eq!(after.entries, before.entries);
    assert_eq!(
        after
            .namespaces
            .iter()
            .filter(|r| r.3 == 1)
            .collect::<Vec<_>>(),
        before
            .namespaces
            .iter()
            .filter(|r| r.3 == 1)
            .collect::<Vec<_>>()
    );
    db.close_backend(backend).await;
    let backend = db
        .open_with_policy(DerivedCachePolicy {
            max_namespaces: 0,
            max_bytes: 0,
        })
        .await
        .unwrap();
    let (derived,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM store_state_namespaces WHERE lifecycle = 0")
            .fetch_one(backend.cache_pool())
            .await
            .unwrap();
    assert_eq!(derived, 0);
    assert_eq!(db.content().await.entries, before.entries);
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn startup_trim_failure_refuses_open_instead_of_exposing_over_budget() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let request = parent_v2_fixture(&db).await;
    let backend = db.open().await.unwrap();
    let token = backend.begin_store_state_staging(request).await.unwrap();
    backend.publish_store_state(token).await.unwrap();
    db.close_backend(backend).await;
    let cache = db.cache_pool().await;
    if db.url.starts_with("sqlite:") {
        cache.execute("CREATE TRIGGER fail_trim BEFORE UPDATE OF status ON store_state_namespaces BEGIN SELECT RAISE(ABORT, 'startup trim failure'); END").await.unwrap();
    } else {
        cache.execute("CREATE FUNCTION fail_trim() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'startup trim failure'; END $$").await.unwrap();
        cache.execute("CREATE TRIGGER fail_trim BEFORE UPDATE OF status ON store_state_namespaces FOR EACH ROW EXECUTE FUNCTION fail_trim()").await.unwrap();
    }
    let before = db.content().await;
    let error = match db
        .open_with_policy(crate::backend::DerivedCachePolicy {
            max_namespaces: 0,
            max_bytes: 0,
        })
        .await
    {
        Ok(_) => panic!("opened over budget"),
        Err(error) => error,
    };
    assert!(!error.is_optional_store_state_unavailable());
    assert!(
        error.to_string().contains("startup trim failure"),
        "{error}"
    );
    assert_eq!(db.content().await, before);
    if db.url.starts_with("sqlite:") {
        cache.close().await;
    }
    db.cleanup().await;
}

#[tokio::test]
async fn malformed_markers_and_missing_v3_columns_refuse_without_ddl() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    db.marker(Some(2)).await;
    db.marker(Some(3)).await;
    let before = db.catalog().await;
    let error = match db.open().await {
        Ok(_) => panic!("ambiguous markers accepted"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("multiple schema version markers"),
        "{error}"
    );
    assert_eq!(db.catalog().await, before);
    db.cleanup().await;

    let Some(db) = TestDatabase::new().await else {
        return;
    };
    parent_v2_fixture(&db).await;
    db.pool
        .execute("UPDATE schema_version SET version = 3")
        .await
        .unwrap();
    let before = db.catalog().await;
    let error = match db.open().await {
        Ok(_) => panic!("missing v3 counters accepted"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("v3 cache counters missing"),
        "{error}"
    );
    assert_eq!(db.catalog().await, before);
    db.cleanup().await;
}

#[tokio::test]
async fn malformed_negative_cache_counters_refuse_open() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    db.close_backend(backend).await;
    db.pool
        .execute("UPDATE store_state_namespaces SET size_bytes = -1")
        .await
        .unwrap();
    let before = db.content().await;
    let error = match db.open().await {
        Ok(_) => panic!("negative accounting accepted"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("malformed Store-state cache counters"),
        "{error}"
    );
    assert_eq!(db.content().await, before);
    db.cleanup().await;
}

#[tokio::test]
async fn local_accounts_upgrade_adds_empty_storage_without_rewriting_v3_data() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    db.close_backend(backend).await;
    // Synthetic previous mainline layout. This is not a migration of live keys.
    db.pool.execute("DROP TABLE non_failed_tips").await.unwrap();
    db.pool.execute("DROP TABLE blob_pins").await.unwrap();
    db.pool.execute("DROP TABLE blobs").await.unwrap();
    db.pool.execute("DROP TABLE local_accounts").await.unwrap();
    db.pool
        .execute("UPDATE schema_version SET version = 3")
        .await
        .unwrap();
    // A v3 open must not redo the earlier cache-accounting backfill.
    db.pool
        .execute("UPDATE store_state_namespaces SET size_bytes = 0")
        .await
        .unwrap();
    let before = db.content().await;
    let reopened = db.open().await.unwrap();
    let counters: Vec<(i64,)> = sqlx::query_as("SELECT size_bytes FROM store_state_namespaces")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        counters,
        [(0,)],
        "v3-to-v4 must not backfill old cache accounting"
    );
    assert_eq!(db.versions().await, [(SCHEMA_VERSION,)]);
    assert_eq!(db.content().await, before);
    assert!(reopened.local_account_names().await.unwrap().is_empty());
    assert!(
        reopened
            .compare_exchange_local_account_record("app", None, b"encrypted")
            .await
            .unwrap()
    );
    db.close_backend(reopened).await;
    let reopened = db.open().await.unwrap();
    assert_eq!(
        reopened.local_account_record("app").await.unwrap().unwrap(),
        b"encrypted"
    );
    assert_eq!(db.content().await, before);
    db.close_backend(reopened).await;
    db.cleanup().await;
}

#[tokio::test]
async fn local_accounts_v4_missing_native_table_is_not_recreated_as_empty() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    backend
        .compare_exchange_local_account_record("app", None, b"encrypted")
        .await
        .unwrap();
    db.close_backend(backend).await;
    db.pool.execute("DROP TABLE local_accounts").await.unwrap();
    let before = db.catalog().await;
    let error = match db.open().await {
        Ok(_) => panic!("missing credential storage was silently recreated"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("missing columns in local_accounts"),
        "{error}"
    );
    assert_eq!(db.catalog().await, before);
    db.cleanup().await;
}

#[tokio::test]
async fn raw_tips_only_consider_children_in_the_owning_tree() {
    use crate::Snapshot;

    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    let root = Entry::root_builder()
        .set_subtree_data("data", b"one tree".to_vec())
        .build()
        .unwrap();
    let other = Entry::root_builder()
        .set_subtree_data("data", b"another tree".to_vec())
        .build()
        .unwrap();
    let id = root.id();
    let pending = Entry::builder(other.id())
        .add_parent(id.clone())
        .add_subtree_parent("data", id.clone())
        .build()
        .unwrap();

    // Raw storage can hold unresolved out-of-order edges. A child belonging
    // to a different tree must not change either frontier when its parent arrives.
    backend.put(other).await.unwrap();
    backend.put(pending).await.unwrap();
    backend.put(root).await.unwrap();
    let expected = Snapshot::from([id.clone()]);
    assert_eq!(
        (
            backend.snapshot(&id).await.unwrap(),
            backend.store_snapshot(&id, "data").await.unwrap()
        ),
        (expected.clone(), expected),
    );

    // Conversely, an out-of-order child from the same tree consumes its parent.
    let parent = Entry::builder(id.clone())
        .add_parent(id.clone())
        .add_subtree_parent("data", id.clone())
        .build()
        .unwrap();
    let child = Entry::builder(id.clone())
        .add_parent(parent.id())
        .add_subtree_parent("data", parent.id())
        .build()
        .unwrap();
    let expected = Snapshot::from([child.id()]);
    backend.put(child).await.unwrap();
    backend.put(parent).await.unwrap();
    assert_eq!(backend.snapshot(&id).await.unwrap(), expected);
    assert_eq!(backend.store_snapshot(&id, "data").await.unwrap(), expected);
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn sql_v5_rebuilds_raw_tips_without_changing_trust_or_content() {
    use crate::{ID, Snapshot, backend::VerificationStatus};

    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    let before = db.content().await;
    let (tip, tree, _) = before.tips.iter().find(|row| row.2.is_empty()).unwrap();
    let tree = ID::parse(tree).unwrap();
    let tip = ID::parse(tip).unwrap();
    for verified in [&tree, &tip] {
        backend
            .update_verification_status(verified, VerificationStatus::Verified)
            .await
            .unwrap();
    }
    let other = Entry::root_builder()
        .set_subtree_data("data", b"independent tree")
        .build()
        .unwrap();
    let pending = Entry::builder(other.id())
        .add_parent(tip.clone())
        .add_subtree_parent("data", tip.clone())
        .build()
        .unwrap();
    backend.put(other).await.unwrap();
    backend.put(pending).await.unwrap();
    let before = db.content().await;
    let frontier = Snapshot::from([tip]);
    assert_eq!(backend.verified_snapshot(&tree).await.unwrap(), frontier);
    db.close_backend(backend).await;

    // v5 lacked blob storage and could omit derived raw tips.
    db.pool.execute("DROP TABLE blob_pins").await.unwrap();
    db.pool.execute("DROP TABLE blobs").await.unwrap();
    db.pool
        .execute("DROP TABLE verified_index_parents")
        .await
        .unwrap();
    db.pool
        .execute("UPDATE schema_version SET version = 5")
        .await
        .unwrap();
    sqlx::query("DELETE FROM tips WHERE tree_id = $1 AND store_name IN ('', 'data')")
        .bind(tree.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    for _ in 0..2 {
        let backend = db.open().await.unwrap();
        assert_eq!(backend.snapshot(&tree).await.unwrap(), frontier);
        assert_eq!(
            backend
                .try_verified_store_boundary(&tree, "data")
                .await
                .unwrap(),
            Some((frontier.clone(), frontier.clone()))
        );
        assert_eq!(backend.verified_snapshot(&tree).await.unwrap(), frontier);
        assert_eq!(db.content().await, before);
        assert_eq!(db.versions().await, [(SCHEMA_VERSION,)]);
        db.close_backend(backend).await;
    }
    db.cleanup().await;
}

#[tokio::test]
async fn non_failed_v4_migration_and_current_reopen_preserve_accounts_and_trust() {
    use crate::{backend::VerificationStatus, snapshot::Snapshot};
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    // Reconstruct the mainline v4 layout from its literal v2 predecessor
    // plus the two cache columns and native account table. Never derive it from CREATE_TABLES under test.
    let request = parent_v2_fixture(&db).await;
    let tree = request.database;
    db.pool
        .execute(
            "ALTER TABLE store_state_namespaces ADD COLUMN size_bytes BIGINT NOT NULL DEFAULT 0",
        )
        .await
        .unwrap();
    db.pool.execute("ALTER TABLE store_state_namespaces ADD COLUMN last_access_tick BIGINT NOT NULL DEFAULT 0").await.unwrap();
    db.pool
        .execute(
            "CREATE TABLE local_accounts (name TEXT PRIMARY KEY NOT NULL, data BYTEA NOT NULL)",
        )
        .await
        .unwrap();
    sqlx::query("INSERT INTO local_accounts (name, data) VALUES ('app', $1)")
        .bind(b"encrypted".as_slice())
        .execute(&db.pool)
        .await
        .unwrap();
    db.pool
        .execute("UPDATE schema_version SET version = 4")
        .await
        .unwrap();
    let pending: (String,) =
        sqlx::query_as("SELECT id FROM entries WHERE verification_status = $1")
            .bind(VerificationStatus::Unverified.as_db_int())
            .fetch_one(&db.pool)
            .await
            .unwrap();
    let pending = crate::entry::ID::parse(&pending.0).unwrap();
    // Match a mainline reopen: remove disposable retired rows, and on SQLite
    // leave only authority in the history file (Derived state lives separately).
    let mut before = db.content().await;
    before.namespaces.retain(|row| row.0 != "unlinked-parent");
    before.records.retain(|row| row.0 != "unlinked-parent");
    if db.url.starts_with("sqlite:") {
        before.namespaces.retain(|row| row.0 == "authority-parent");
        before.records.retain(|row| row.0 == "authority-parent");
    }
    let verified_before: Vec<(String, String)> =
        sqlx::query_as("SELECT tree_id, entry_id FROM verified_tips ORDER BY 1, 2")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    let backend = db.open().await.unwrap();
    assert_eq!(db.versions().await, [(SCHEMA_VERSION,)]);
    assert_eq!(
        backend.local_account_record("app").await.unwrap().unwrap(),
        b"encrypted"
    );
    assert_eq!(
        backend.verified_snapshot(&tree).await.unwrap(),
        Snapshot::from([crate::entry::ID::parse(&verified_before[0].1).unwrap()])
    );
    assert_eq!(
        backend.non_failed_snapshot(&tree).await.unwrap(),
        Snapshot::from([pending.clone()])
    );
    assert_eq!(
        db.content().await,
        before,
        "migration preserves history, trust and authority"
    );
    let (size,): (i64,) = sqlx::query_as(
        "SELECT size_bytes FROM store_state_namespaces WHERE namespace_id = 'authority-parent'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(size, 0, "v4 migration must not repeat cache backfill");
    db.close_backend(backend).await;
    // Ordinary current open trusts the persisted frontier, never reconstructs.
    db.pool
        .execute("DELETE FROM non_failed_tips")
        .await
        .unwrap();
    let backend = db.open().await.unwrap();
    assert!(backend.non_failed_snapshot(&tree).await.unwrap().is_empty());
    backend.repair_verification(&tree).await.unwrap();
    assert_eq!(
        backend.non_failed_snapshot(&tree).await.unwrap(),
        Snapshot::from([pending])
    );
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn non_failed_tip_failure_rolls_back_put_and_rejection() {
    use crate::{backend::VerificationStatus, snapshot::Snapshot};
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    let root = Entry::root_builder().build().unwrap();
    let tree = root.id();
    backend.put(root).await.unwrap();
    let child = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .build()
        .unwrap();
    if backend.is_sqlite() {
        db.pool.execute("CREATE TRIGGER fail_non_failed_tip BEFORE INSERT ON non_failed_tips BEGIN SELECT RAISE(ABORT, 'injected tip failure'); END").await.unwrap();
    } else {
        db.pool.execute("CREATE FUNCTION fail_non_failed_tip() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected tip failure'; END $$").await.unwrap();
        db.pool.execute("CREATE TRIGGER fail_non_failed_tip BEFORE INSERT ON non_failed_tips FOR EACH ROW EXECUTE FUNCTION fail_non_failed_tip()").await.unwrap();
    }
    assert!(backend.put(child.clone()).await.is_err());
    assert!(backend.get(&child.id()).await.is_err());
    assert_eq!(
        backend.non_failed_snapshot(&tree).await.unwrap(),
        Snapshot::from([tree.clone()])
    );
    if backend.is_sqlite() {
        db.pool
            .execute("DROP TRIGGER fail_non_failed_tip")
            .await
            .unwrap();
    } else {
        db.pool
            .execute("DROP TRIGGER fail_non_failed_tip ON non_failed_tips")
            .await
            .unwrap();
    }
    backend.put(child.clone()).await.unwrap();
    if backend.is_sqlite() {
        db.pool.execute("CREATE TRIGGER fail_non_failed_tip BEFORE INSERT ON non_failed_tips BEGIN SELECT RAISE(ABORT, 'injected tip failure'); END").await.unwrap();
    } else {
        db.pool.execute("CREATE TRIGGER fail_non_failed_tip BEFORE INSERT ON non_failed_tips FOR EACH ROW EXECUTE FUNCTION fail_non_failed_tip()").await.unwrap();
    }
    assert!(
        backend
            .update_verification_status(&child.id(), VerificationStatus::Failed)
            .await
            .is_err()
    );
    assert_eq!(
        backend.get_verification_status(&child.id()).await.unwrap(),
        VerificationStatus::Unverified
    );
    assert_eq!(
        backend.non_failed_snapshot(&tree).await.unwrap(),
        Snapshot::from([child.id()])
    );
    assert_eq!(
        backend.snapshot(&tree).await.unwrap(),
        Snapshot::from([child.id()])
    );
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn non_failed_hot_path_uses_retained_and_direct_edge_indexes() {
    use crate::backend::VerificationStatus;
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    let root = Entry::root_builder().build().unwrap();
    let tree = root.id();
    backend.put(root).await.unwrap();
    // Query-planner-only same-tree rows: a point update must not scan the
    // tree's history, even when its tree_id index is no longer selective.
    sqlx::query(
        "WITH RECURSIVE numbers(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM numbers WHERE n < 4096)
        INSERT INTO entries (id, tree_id, entry_cbor) SELECT 'other-' || n, $2, $1 FROM numbers",
    )
    .bind(Vec::<u8>::new())
    .bind(tree.to_string())
    .execute(&db.pool)
    .await
    .unwrap();
    db.pool.execute("INSERT INTO tree_parents (child_id, parent_id) SELECT id, id FROM entries WHERE id LIKE 'other-%'").await.unwrap();
    db.pool.execute("ANALYZE").await.unwrap();
    let query = if backend.is_sqlite() {
        format!(
            "EXPLAIN QUERY PLAN {}",
            super::super::non_failed::INSERT_IF_TIP
        )
    } else {
        format!(
            "EXPLAIN (ANALYZE, COSTS OFF) {}",
            super::super::non_failed::INSERT_IF_TIP
        )
    };
    // SAFETY: only a fixed EXPLAIN prefix and the production constant are joined.
    let plan = if backend.is_sqlite() {
        let rows: Vec<(i64, i64, i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(query))
            .bind(tree.to_string())
            .bind(tree.to_string())
            .bind(VerificationStatus::Failed.as_db_int())
            .fetch_all(&db.pool)
            .await
            .unwrap();
        rows.into_iter()
            .map(|(_, _, _, detail)| detail)
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        let rows: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(query))
            .bind(tree.to_string())
            .bind(tree.to_string())
            .bind(VerificationStatus::Failed.as_db_int())
            .fetch_all(&db.pool)
            .await
            .unwrap();
        rows.into_iter()
            .map(|(detail,)| detail)
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(
        !plan.contains("Seq Scan") && !plan.contains("SCAN "),
        "unexpected full scan:\n{plan}"
    );
    assert!(
        plan.contains("idx_tree_parents_parent"),
        "direct children must use the reverse-edge index:\n{plan}"
    );
    eprintln!("non-Failed mutation query plan:\n{plan}");
    db.close_backend(backend).await;
    db.cleanup().await;
}

/// The v10 upgrade adds only blob storage to the already-indexed v9 layout.
#[tokio::test]
async fn blob_tables_upgrade_mainline_v9_and_persist_on_reopen() {
    use crate::{backend::VerificationStatus, constants::INDEX};

    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    let root = Entry::root_builder()
        .set_subtree_data(INDEX, b"root index")
        .build()
        .unwrap();
    let tree = root.id();
    let child = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .build()
        .unwrap();
    let child_id = child.id();
    for entry in [root, child] {
        let id = entry.id();
        backend.put(entry).await.unwrap();
        backend
            .update_verification_status(&id, VerificationStatus::Verified)
            .await
            .unwrap();
    }
    let verified = backend.verified_snapshot(&tree).await.unwrap();
    let non_failed = backend.non_failed_snapshot(&tree).await.unwrap();
    let index_rows = db.verified_index_rows().await;
    assert_eq!(index_rows.len(), 2);
    db.close_backend(backend).await;
    let store_tips = db.verified_store_tip_rows().await;
    assert!(!store_tips.is_empty());
    // The v10 DDL is additive. Dropping the blob tables also drops their
    // index, leaving the v9 history layout and retained rows.
    db.pool.execute("DROP TABLE blob_pins").await.unwrap();
    db.pool.execute("DROP TABLE blobs").await.unwrap();
    db.pool
        .execute("UPDATE schema_version SET version = 9")
        .await
        .unwrap();
    let before = db.content().await;
    let backend = db.open().await.expect("mainline v9 must migrate to v10");
    assert_eq!(db.verified_store_tip_rows().await, store_tips);
    assert_eq!(db.versions().await, vec![(SCHEMA_VERSION,)]);
    assert!(backend.all_blob_meta().await.unwrap().is_empty());
    assert!(backend.pinned_cids().await.unwrap().is_empty());
    assert_eq!(db.content().await, before);
    assert_eq!(db.verified_index_rows().await, index_rows);
    let data = b"new bytes after supported reopen".to_vec();
    let cid = crate::ID::from_bytes(&data);
    backend.put_blob(&cid, data.clone()).await.unwrap();
    backend.pin_blob("local-owner", "db", &cid).await.unwrap();
    backend.touch_blob_accessed(&cid, 1234).await.unwrap();
    db.close_backend(backend).await;
    let backend = db.open().await.unwrap();
    assert_eq!(db.versions().await, [(SCHEMA_VERSION,)]);
    assert_eq!(db.verified_store_tip_rows().await, store_tips);
    assert_eq!(backend.get_blob(&cid).await.unwrap(), Some(data));
    assert!(backend.pinned_cids().await.unwrap().contains(&cid));
    assert_eq!(
        backend.all_blob_meta().await.unwrap()[0].last_accessed,
        1234
    );
    assert_eq!(db.content().await, before);
    assert_eq!(db.verified_index_rows().await, index_rows);
    assert_eq!(backend.verified_snapshot(&tree).await.unwrap(), verified);
    assert_eq!(
        backend.non_failed_snapshot(&tree).await.unwrap(),
        non_failed
    );
    assert_eq!(
        backend
            .verified_index_parents(&tree, &child_id)
            .await
            .unwrap(),
        Some(vec![tree.clone()])
    );
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn blob_current_missing_table_refuses_without_recreating_content() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.close_backend(backend).await;
    db.pool.execute("DROP TABLE blobs").await.unwrap();
    let before = db.catalog().await;
    assert!(db.open().await.is_err());
    assert_eq!(db.catalog().await, before);
    db.cleanup().await;
}

#[tokio::test]
async fn disk_blob_reads_enforce_size_bounds() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let backend = db.open().await.unwrap().with_blob_dir(dir.path());
    let cap = crate::backend::DEFAULT_MAX_BLOB_BYTES;
    let mut bytes = vec![8; 40_000];
    bytes.resize(cap, 0);
    let cid = crate::ID::from_bytes(&bytes);
    assert_eq!(backend.get_blob(&cid).await.unwrap(), None);
    backend.put_blob(&cid, bytes).await.unwrap();
    let path = std::fs::read_dir(dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let set_size = async |size: usize| {
        sqlx::query("UPDATE blobs SET size = $1 WHERE cid = $2")
            .bind(size as i64)
            .bind(cid.to_string())
            .execute(&db.pool)
            .await
            .unwrap();
    };
    for (declared, actual) in [(cap + 1, cap), (cap, cap + 1), (cap + 1, cap + 1)] {
        set_size(declared).await;
        file.set_len(actual as u64).unwrap(); // sparse extension, no oversized write
        for result in [
            backend.get_blob(&cid).await,
            backend.get_blob_range(&cid, 0..1).await,
        ] {
            assert!(
                matches!(result, Err(crate::Error::Backend(e)) if matches!(*e,
                    BackendError::BlobTooLarge { size, max } if size == cap + 1 && max == cap
                )),
                "declared {declared}, actual {actual}"
            );
        }
    }

    set_size(cap).await;
    file.set_len(cap as u64).unwrap();
    assert_eq!(backend.get_blob(&cid).await.unwrap().unwrap().len(), cap);
    let end = cap as u64;
    assert_eq!(
        backend
            .get_blob_range(&cid, end - 1..end + 1)
            .await
            .unwrap(),
        Some(vec![0])
    );
    let reversed = std::ops::Range { start: end, end: 0 };
    assert_eq!(
        backend.get_blob_range(&cid, reversed).await.unwrap(),
        Some(Vec::new())
    );
    file.set_len(end - 1).unwrap();
    assert!(
        matches!(backend.get_blob(&cid).await, Err(crate::Error::Backend(e)) if matches!(*e,
            BackendError::BlobSizeMismatch { declared, actual, .. }
                if declared == end && actual == end - 1
        ))
    );
    drop(file);
    std::fs::remove_file(path).unwrap();
    assert!(
        matches!(backend.get_blob(&cid).await, Err(crate::Error::Backend(e)) if matches!(*e,
            BackendError::BlobFileMissing { .. }
        ))
    );
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn sql_inline_blob_reads_enforce_size_bounds() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    let cap = crate::backend::DEFAULT_MAX_BLOB_BYTES;
    let mut bytes = vec![0; cap + 1];
    bytes[cap - 1] = 7;
    let cid = crate::ID::from_bytes(&bytes[..cap]);
    assert_eq!(backend.get_blob(&cid).await.unwrap(), None);
    assert_eq!(backend.get_blob_range(&cid, 0..1).await.unwrap(), None);
    backend.put_blob(&cid, bytes[..cap].to_vec()).await.unwrap();
    assert_eq!(
        backend.get_blob(&cid).await.unwrap().unwrap(),
        &bytes[..cap]
    );
    let end = cap as u64;
    for (range, expected) in [
        (end - 1..u64::MAX, vec![7]),
        (u64::MAX - 1..u64::MAX, vec![]),
        (std::ops::Range { start: end, end: 0 }, vec![]),
        (0..0, vec![]),
    ] {
        assert_eq!(
            backend.get_blob_range(&cid, range).await.unwrap(),
            Some(expected)
        );
    }
    assert_eq!(
        backend
            .get_blob_range(&cid, 0..u64::MAX)
            .await
            .unwrap()
            .unwrap(),
        &bytes[..cap]
    );

    let set_size = async |size: i64| {
        sqlx::query("UPDATE blobs SET size = $1 WHERE cid = $2")
            .bind(size)
            .bind(cid.to_string())
            .execute(&db.pool)
            .await
            .unwrap();
    };
    let reads = async || {
        [
            backend.get_blob(&cid).await,
            backend.get_blob_range(&cid, 0..1).await,
            backend.get_blob_range(&cid, 0..0).await,
            backend.get_blob_range(&cid, 0..u64::MAX).await,
        ]
    };
    set_size(0).await;
    for result in reads().await {
        assert!(
            matches!(result, Err(crate::Error::Backend(e)) if matches!(*e,
            BackendError::BlobSizeMismatch { declared: 0, actual, .. } if actual == end))
        );
    }
    set_size(-1).await;
    for result in reads().await {
        assert!(
            matches!(result, Err(crate::Error::Backend(e)) if matches!(*e,
            BackendError::StateInconsistency { .. }))
        );
    }
    let assert_too_large = |result| {
        assert!(
            matches!(result, Err(crate::Error::Backend(e)) if matches!(*e,
            BackendError::BlobTooLarge { size, max } if size == cap + 1 && max == cap))
        );
    };
    set_size(end as i64 + 1).await;
    for result in reads().await {
        assert_too_large(result);
    }
    set_size(end as i64).await;
    sqlx::query("UPDATE blobs SET data = $1 WHERE cid = $2")
        .bind(bytes)
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    for result in reads().await {
        assert_too_large(result);
    }
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn sql_blob_header_enforces_outboard_size() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    let bytes = vec![7; 16_385];
    let cid = crate::ID::from_bytes(&bytes);
    let outboard = crate::blob::bao::compute_outboard(&bytes);
    assert_eq!(backend.get_blob_header(&cid).await.unwrap(), None);
    backend.put_blob(&cid, bytes.clone()).await.unwrap();
    assert_eq!(
        backend.get_blob_header(&cid).await.unwrap(),
        Some((bytes.len() as u64, outboard.clone()))
    );
    let cap = crate::backend::DEFAULT_MAX_BLOB_BYTES;
    for actual in [outboard.len() + 1, outboard.len() - 1, cap / 256] {
        sqlx::query("UPDATE blobs SET outboard = $1 WHERE cid = $2")
            .bind(vec![0u8; actual])
            .bind(cid.to_string())
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(
            matches!(backend.get_blob_header(&cid).await, Err(crate::Error::Backend(e))
            if matches!(*e, BackendError::BlobStreamInvalid { .. })),
            "outboard length {actual}"
        );
    }
    for size in [i64::MIN, cap as i64 + 1] {
        sqlx::query("UPDATE blobs SET size = $1, outboard = $2 WHERE cid = $3")
            .bind(size)
            .bind(Vec::<u8>::new())
            .bind(cid.to_string())
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(backend.get_blob_header(&cid).await.is_err());
    }
    let empty = crate::ID::from_bytes([]);
    backend.put_blob(&empty, Vec::new()).await.unwrap();
    assert_eq!(
        backend.get_blob_header(&empty).await.unwrap(),
        Some((0, Vec::new()))
    );
    assert_eq!(
        backend.get_blob_range(&empty, 0..u64::MAX).await.unwrap(),
        Some(Vec::new())
    );
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn sqlite_blob_reads_reject_non_blob_values() {
    if std::env::var("TEST_BACKEND").as_deref() != Ok("sqlite") {
        return;
    }
    let db = TestDatabase::new().await.expect("SQLite fixture");
    let backend = db.open().await.expect("open SQLite backend");
    assert!(backend.is_sqlite());
    let bytes = b"a\0b".to_vec();
    let size = bytes.len() as i64;
    let cid = crate::ID::from_bytes(&bytes);
    let outboard = crate::blob::bao::compute_outboard(&bytes);
    assert!(outboard.is_empty());
    backend.put_blob(&cid, bytes.clone()).await.unwrap();
    assert_eq!(
        backend.get_blob_range(&cid, 0..1).await.unwrap(),
        Some(vec![b'a'])
    );
    assert_eq!(backend.get_blob(&cid).await.unwrap(), Some(bytes.clone()));
    assert_eq!(
        backend.get_blob_header(&cid).await.unwrap(),
        Some((size as u64, outboard))
    );

    let row_shape = async || {
        sqlx::query_as::<_, (i64, String, i64, i64, String, i64)>(
            "SELECT size, typeof(data), length(data), length(CAST(data AS BLOB)), \
             typeof(outboard), length(outboard) FROM blobs WHERE cid = $1",
        )
        .bind(cid.to_string())
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    assert_eq!(
        row_shape().await,
        (size, "blob".into(), size, size, "blob".into(), 0)
    );

    // SQLite length(TEXT) ignores the bytes from the NUL onward, so a character
    // count can match the declared size even though the value is not a BLOB.
    let updated =
        sqlx::query("UPDATE blobs SET size = 1, data = CAST(data AS TEXT) WHERE cid = $1")
            .bind(cid.to_string())
            .execute(&db.pool)
            .await
            .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    assert_eq!(
        row_shape().await,
        (1, "text".into(), 1, size, "blob".into(), 0)
    );
    let range = backend.get_blob_range(&cid, 0..1).await;
    let full = backend.get_blob(&cid).await;

    let updated = sqlx::query("UPDATE blobs SET size = $1, data = $2 WHERE cid = $3")
        .bind(size)
        .bind(bytes)
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let updated = sqlx::query("UPDATE blobs SET outboard = '' WHERE cid = $1")
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    assert_eq!(
        row_shape().await,
        (size, "blob".into(), size, size, "text".into(), 0)
    );
    let header = backend.get_blob_header(&cid).await;

    db.close_backend(backend).await;
    db.cleanup().await;

    let outcomes = [
        ("range", range.map(|value| value.is_some())),
        ("full", full.map(|value| value.is_some())),
        ("header", header.map(|value| value.is_some())),
    ]
    .map(|(read, result)| {
        let variant = match result {
            Err(crate::Error::Backend(err)) => match *err {
                BackendError::BlobStreamInvalid { cid: rejected } if rejected == cid => {
                    "BlobStreamInvalid (matching CID)"
                }
                BackendError::BlobStreamInvalid { .. } => "BlobStreamInvalid (wrong CID)",
                BackendError::SqlxError { .. } => "SqlxError",
                BackendError::BlobSizeMismatch { .. } => "BlobSizeMismatch",
                BackendError::StateInconsistency { .. } => "StateInconsistency",
                _ => "other BackendError",
            },
            Err(_) => "non-backend error",
            Ok(true) => "Ok(Some)",
            Ok(false) => "Ok(None)",
        };
        (read, variant)
    });
    assert_eq!(
        outcomes,
        ["range", "full", "header"].map(|read| (read, "BlobStreamInvalid (matching CID)"))
    );
}

#[tokio::test]
async fn blob_retry_repairs_existing_tier_after_reopen() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let backend = db.open().await.unwrap();
    let inline = vec![7u8; 40_000];
    let disk = vec![8u8; 40_000];
    let inline_id = crate::ID::from_bytes(&inline);
    let disk_id = crate::ID::from_bytes(&disk);
    // Enabling the file tier must not move an existing large inline row.
    backend.put_blob(&inline_id, inline.clone()).await.unwrap();
    let backend = backend.with_blob_dir(dir.path());
    backend.put_blob(&disk_id, disk.clone()).await.unwrap();
    let file = std::fs::read_dir(dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    for cid in [&inline_id, &disk_id] {
        backend.pin_blob("a", "db", cid).await.unwrap();
    }
    let damaged = vec![0u8; inline.len()];
    std::fs::write(&file, &damaged).unwrap();
    sqlx::query("UPDATE blobs SET data = $1 WHERE file_id IS NULL")
        .bind(&damaged)
        .execute(&db.pool)
        .await
        .unwrap();
    for cid in [&inline_id, &disk_id] {
        assert!(backend.get_blob(cid).await.is_err());
    }
    sqlx::query("UPDATE blobs SET size = 1, outboard = $1")
        .bind(Vec::<u8>::new())
        .execute(&db.pool)
        .await
        .unwrap();
    for (cid, bytes) in [(&inline_id, &inline), (&disk_id, &disk)] {
        backend.put_blob(cid, bytes.clone()).await.unwrap();
    }
    db.close_backend(backend).await;

    let backend = db.open().await.unwrap().with_blob_dir(dir.path());
    let current: String = sqlx::query_scalar("SELECT file_id FROM blobs WHERE cid = $1")
        .bind(disk_id.to_string())
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_ne!(dir.path().join(&current), file);
    assert!(
        !file.exists(),
        "successful retry must retire the old generation"
    );
    assert_eq!(std::fs::read(dir.path().join(current)).unwrap(), disk);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    for (cid, bytes) in [(inline_id, inline), (disk_id, disk)] {
        assert!(backend.pinned_cids().await.unwrap().contains(&cid));
        assert_eq!(
            backend.get_blob_header(&cid).await.unwrap(),
            Some((
                bytes.len() as u64,
                crate::blob::bao::compute_outboard(&bytes)
            ))
        );
        assert_eq!(backend.get_blob(&cid).await.unwrap(), Some(bytes));
    }
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn blob_corrupt_range_metadata_returns_error() {
    check_blob_range_metadata(false).await;
    check_blob_range_metadata(true).await;
}

async fn check_blob_range_metadata(disk: bool) {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let backend = db.open().await.unwrap();
    let backend = if disk {
        backend.with_blob_dir(dir.path())
    } else {
        backend
    };
    let (instance, admin) = crate::Instance::create_backend(
        Box::new(backend),
        crate::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let bytes = vec![7u8; 100_000];
    let cid = instance.put_blob(bytes.clone()).await.unwrap();
    assert_eq!(
        instance.get_blob_range(&cid, 40_000..40_123).await.unwrap(),
        Some(bytes[40_000..40_123].to_vec())
    );
    let empty_ranges = [
        40_000..40_000,
        std::ops::Range {
            start: 40_000,
            end: 10,
        },
        100_001..100_002,
    ];
    for range in empty_ranges.clone() {
        assert_eq!(
            instance.get_blob_range(&cid, range).await.unwrap(),
            Some(Vec::new())
        );
    }
    let empty = instance.put_blob(Vec::new()).await.unwrap();
    assert_eq!(
        instance.get_blob_range(&empty, 0..1).await.unwrap(),
        Some(Vec::new())
    );
    sqlx::query("UPDATE blobs SET outboard = $1 WHERE cid = $2")
        .bind(vec![0u8])
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(
        matches!(instance.get_blob_range(&cid, 40_000..40_123).await,
        Err(crate::Error::Backend(e)) if matches!(*e, BackendError::BlobStreamInvalid { .. }))
    );

    // A failed verification must not make a blob younger. Also test a window
    // that fits the real data but would look past-EOF with the recorded size.
    let access_time = || async {
        sqlx::query_scalar::<_, i64>("SELECT last_accessed FROM blobs WHERE cid = $1")
            .bind(cid.to_string())
            .fetch_one(&db.pool)
            .await
            .unwrap()
    };
    sqlx::query("UPDATE blobs SET last_accessed = 1 WHERE cid = $1")
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(instance.get_blob_range(&cid, 40_000..40_123).await.is_err());
    assert_eq!(access_time().await, 1);

    // Keep the expected outboard length so only proof verification catches it.
    sqlx::query("UPDATE blobs SET outboard = $1 WHERE cid = $2")
        .bind(vec![
            0u8;
            crate::blob::bao::outboard_size(bytes.len() as u64)
                as usize
        ])
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    for range in empty_ranges {
        assert!(matches!(instance.get_blob_range(&cid, range).await,
            Err(crate::Error::Backend(e)) if matches!(*e, BackendError::BlobStreamInvalid { .. })));
        assert_eq!(access_time().await, 1);
    }

    // Give the claimed three-byte blob a correctly sized (empty) outboard
    // so the read reaches the declared-versus-actual data length check.
    sqlx::query("UPDATE blobs SET size = 3, outboard = $1 WHERE cid = $2")
        .bind(Vec::<u8>::new())
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(
        matches!(instance.get_blob_range(&cid, 40_000..40_123).await,
        Err(crate::Error::Backend(e)) if matches!(*e, BackendError::BlobSizeMismatch { declared: 3, actual: 100_000, .. }))
    );
    assert_eq!(access_time().await, 1);

    // Invalid persisted sizes are rejected before they select a byte window.
    // Mark the file ID invalid so that touching backing storage first would
    // give the wrong error instead of triggering the up-front size guard.
    sqlx::query("UPDATE blobs SET size = $1, file_id = 'invalid', data = NULL WHERE cid = $2")
        .bind(crate::backend::DEFAULT_MAX_BLOB_BYTES as i64 + 1)
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(matches!(instance.get_blob_range(&cid, 0..u64::MAX).await,
        Err(crate::Error::Backend(e)) if matches!(*e, BackendError::BlobTooLarge { .. })));
    sqlx::query("UPDATE blobs SET size = -1 WHERE cid = $1")
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(matches!(instance.get_blob_range(&cid, 0..1).await,
        Err(crate::Error::Backend(e)) if matches!(*e, BackendError::StateInconsistency { .. })));
    drop(admin);
    drop(instance);
    db.cleanup().await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn blob_wanted_failed_full_replacement_survives_sqlite_reopen() -> Result<()> {
    use crate::{Instance, NewAccount, blob::MAX_WANTED_BLOBS, crdt::Doc, instance::GcOptions};

    let Some(db) = TestDatabase::new().await else {
        return Ok(());
    };
    if !db.url.starts_with("sqlite:") {
        db.cleanup().await;
        return Ok(());
    }
    let (instance, mut account) = Instance::create_backend(
        Box::new(db.open().await?),
        NewAccount::passwordless("owner"),
    )
    .await?;
    let key = account.get_default_key()?;
    let database = account.create_database(Doc::new(), &key).await?;
    let other = account.create_database(Doc::new(), &key).await?;
    let root = database.root_id().clone();
    let other_root = other.root_id().clone();
    let retired = instance.put_blob(b"old only".to_vec()).await?;
    let shared = instance.put_blob(b"shared".to_vec()).await?;
    let held = instance.put_blob(b"operation hold".to_vec()).await?;
    let replacement_bytes = b"new only";
    let replacement = instance.put_blob(replacement_bytes.to_vec()).await?;
    instance
        .require_local_engine()?
        .pin_blob("operation-hold", "", &held)
        .await?;
    // A legacy engine owner can look like an Account root and a login ID.
    let legacy = instance.put_blob(b"legacy engine root".to_vec()).await?;
    instance
        .require_local_engine()?
        .pin_blob(
            &format!("eidetica:wanted:v1/{}/archive", account.account().id()),
            &root.to_string(),
            &legacy,
        )
        .await?;
    other.set_wanted_blobs([shared.clone()]).await?;

    let common: Vec<_> = (0..MAX_WANTED_BLOBS - 2)
        .map(|i| crate::ID::from_bytes(i.to_le_bytes()))
        .collect();
    let mut old = common.clone();
    old.extend([retired.clone(), shared.clone()]);
    old.sort_unstable();
    let mut new = common;
    new.extend([
        replacement.clone(),
        crate::ID::from_bytes(b"not yet present"),
    ]);
    new.sort_unstable();
    database.set_wanted_blobs(old.clone()).await?;

    // Interrupt the replacement at removal: the old loop has already durably
    // inserted both new CIDs by this point, so it leaks a 4098-entry set.
    db.pool
        .execute(
            "CREATE TRIGGER fail_wanted_removal BEFORE DELETE ON blob_pins
             BEGIN SELECT RAISE(ABORT, 'injected wanted removal failure'); END",
        )
        .await
        .unwrap();
    let error = database.set_wanted_blobs(new.clone()).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("injected wanted removal failure")
    );
    drop((other, database, account, instance));

    let instance = Instance::open_backend(Box::new(db.open().await?)).await?;
    let account = instance.login_account("owner", "").await?;
    let database = account.open_database(&root).await?;
    let other = account.open_database(&other_root).await?;
    let status = database.wanted_blob_status().await?;
    assert!(status.iter().map(|entry| &entry.cid).eq(&old));
    assert!(
        status
            .iter()
            .all(|entry| { entry.is_available() == (entry.cid == retired || entry.cid == shared) })
    );

    db.pool
        .execute("DROP TRIGGER fail_wanted_removal")
        .await
        .unwrap();
    let collect = GcOptions {
        min_age_ms: 0,
        ..Default::default()
    };
    assert_eq!(instance.gc_blobs(collect.clone()).await?.evicted_count, 1);
    assert!(instance.get_blob_local(&replacement).await?.is_none());
    for cid in [&retired, &shared, &held, &legacy] {
        assert!(instance.get_blob_local(cid).await?.is_some());
    }

    instance.put_blob(replacement_bytes.to_vec()).await?;
    database.set_wanted_blobs(new.clone()).await?;
    let status = database.wanted_blob_status().await?;
    assert!(status.iter().map(|entry| &entry.cid).eq(&new));
    assert!(
        status
            .iter()
            .all(|entry| entry.is_available() == (entry.cid == replacement))
    );
    assert_eq!(other.wanted_blobs().await?, vec![shared.clone()]);
    assert_eq!(instance.gc_blobs(collect).await?.evicted_count, 1);
    assert!(instance.get_blob_local(&retired).await?.is_none());
    for cid in [&replacement, &shared, &held, &legacy] {
        assert!(instance.get_blob_local(cid).await?.is_some());
    }
    println!(
        "BLOB_WANTED SQLite injected removal failure reached; old set survived reopen; replacement and GC succeeded"
    );
    drop((database, other, account, instance));
    db.cleanup().await;
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn sqlite_blob_unlink_requires_durable_commit() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    if !db.url.starts_with("sqlite:") {
        db.cleanup().await;
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let backend = db.open().await.unwrap().with_blob_dir(dir.path());
    let bytes = vec![73u8; 40_000];
    let cid = crate::ID::from_bytes(&bytes);
    backend.put_blob(&cid, bytes.clone()).await.unwrap();
    let file = std::fs::read_dir(dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let (sync,): (i64,) = sqlx::query_as("PRAGMA synchronous")
        .fetch_one(backend.pool())
        .await
        .unwrap();
    assert_eq!(sync, 1, "ordinary history connection uses WAL/NORMAL");
    db.pool
        .execute(
            "CREATE TRIGGER require_durable_blob_delete BEFORE DELETE ON blobs
         WHEN (SELECT synchronous FROM pragma_synchronous) < 2
         BEGIN SELECT RAISE(ABORT, 'blob deletion is not durable'); END",
        )
        .await
        .unwrap();
    let normal_error = sqlx::query("DELETE FROM blobs WHERE cid = $1")
        .bind(cid.to_string())
        .execute(backend.pool())
        .await
        .unwrap_err();
    assert!(
        normal_error
            .to_string()
            .contains("blob deletion is not durable")
    );
    // Make the DELETE itself succeed but the final COMMIT fail.
    db.pool.execute(
        "CREATE TABLE blob_commit_guard (cid TEXT REFERENCES blobs(cid) DEFERRABLE INITIALLY DEFERRED)"
    ).await.unwrap();
    sqlx::query("INSERT INTO blob_commit_guard VALUES ($1)")
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();

    let observed = backend.all_blob_meta().await.unwrap().pop().unwrap();
    let error = backend.evict_blob(&observed).await.unwrap_err().to_string();
    assert!(
        error.contains("Failed to commit blob delete") && error.contains("FOREIGN KEY"),
        "{error}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    assert_eq!(backend.get_blob(&cid).await.unwrap(), Some(bytes));

    db.pool
        .execute("DELETE FROM blob_commit_guard")
        .await
        .unwrap();
    assert!(backend.evict_blob(&observed).await.unwrap());
    assert!(!file.exists());
    assert_eq!(backend.get_blob(&cid).await.unwrap(), None);
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn sql_blob_gc_rechecks_disk_generation_and_inline_recency() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let backend = db.open().await.unwrap().with_blob_dir(dir.path());
    let disk = vec![67; 40_000];
    let disk_cid = crate::ID::from_bytes(&disk);
    let inline = b"inline GC recheck".to_vec();
    let inline_cid = crate::ID::from_bytes(&inline);
    backend.put_blob(&disk_cid, disk.clone()).await.unwrap();
    backend.put_blob(&inline_cid, inline.clone()).await.unwrap();
    let observed = backend.all_blob_meta().await.unwrap();
    backend.put_blob(&disk_cid, disk.clone()).await.unwrap();
    backend
        .touch_blob_accessed(&inline_cid, 1_000)
        .await
        .unwrap();
    for meta in observed {
        assert!(!backend.evict_blob(&meta).await.unwrap());
    }
    assert_eq!(backend.get_blob(&disk_cid).await.unwrap(), Some(disk));
    assert_eq!(backend.get_blob(&inline_cid).await.unwrap(), Some(inline));
    for meta in backend.all_blob_meta().await.unwrap() {
        assert!(backend.evict_blob(&meta).await.unwrap());
    }
    assert!(backend.all_blob_meta().await.unwrap().is_empty());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    db.close_backend(backend).await;
    db.cleanup().await;
}

#[tokio::test]
async fn sql_blob_gc_rejects_invalid_sizes_before_eviction() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let backend = db.open().await.unwrap().with_blob_dir(dir.path());
    let (instance, admin) = crate::Instance::create_backend(
        Box::new(backend),
        crate::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let good = vec![5u8; 40_000];
    instance.put_blob(good.clone()).await.unwrap();
    let cids = [
        instance.put_blob(vec![1u8]).await.unwrap(),
        instance.put_blob(vec![2u8]).await.unwrap(),
        instance.put_blob(vec![3u8]).await.unwrap(),
    ];
    db.pool
        .execute("UPDATE blobs SET last_accessed = 1")
        .await
        .unwrap();
    let blob_rows = async || {
        sqlx::query_as::<_, (String, i64, Option<String>, i64)>(
            "SELECT cid, size, file_id, last_accessed FROM blobs ORDER BY cid",
        )
        .fetch_all(&db.pool)
        .await
        .unwrap()
    };
    let baseline = blob_rows().await;
    let path = dir.path().join(
        baseline
            .iter()
            .find_map(|(_, _, file, _)| file.as_ref())
            .unwrap(),
    );
    for (sizes, negative) in [
        ([-1, 1, 1], true),
        (
            [crate::backend::DEFAULT_MAX_BLOB_BYTES as i64 + 1, 1, 1],
            false,
        ),
        // Unchecked addition would overflow if these rows reached GC.
        ([i64::MAX, i64::MAX, 2], false),
    ] {
        for (cid, size) in cids.iter().zip(sizes) {
            sqlx::query("UPDATE blobs SET size = $1 WHERE cid = $2")
                .bind(size)
                .bind(cid.to_string())
                .execute(&db.pool)
                .await
                .unwrap();
        }
        let before = blob_rows().await;
        let result = instance
            .gc_blobs(crate::GcOptions {
                max_total_bytes: Some(0),
                min_age_ms: 0,
            })
            .await;
        assert!(
            matches!(&result, Err(crate::Error::Backend(e)) if matches!(e.as_ref(),
            BackendError::StateInconsistency { .. } if negative
        ) || matches!(e.as_ref(), BackendError::BlobTooLarge { .. } if !negative)),
            "malformed sizes {sizes:?} must fail GC, got {result:?}"
        );
        assert_eq!(blob_rows().await, before);
        assert_eq!(std::fs::read(&path).unwrap(), good);
    }
    drop(admin);
    drop(instance);
    db.cleanup().await;
}

#[tokio::test]
async fn sql_blob_put_commit_failure_preserves_existing_and_hides_new() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let blob_dir = dir.path().join("blobs");
    let backend = db.open().await.unwrap().with_blob_dir(&blob_dir);
    let fresh = vec![73u8; 40_000];
    let fresh_cid = crate::ID::from_bytes(&fresh);
    let pinned = vec![74u8; 40_000];
    let pinned_cid = crate::ID::from_bytes(&pinned);
    backend.put_blob(&pinned_cid, pinned.clone()).await.unwrap();
    backend.pin_blob("owner", "db", &pinned_cid).await.unwrap();
    backend.touch_blob_accessed(&pinned_cid, 123).await.unwrap();
    let pinned_row = async || {
        sqlx::query_as::<_, (String, i64, Option<Vec<u8>>, Vec<u8>, i64)>(
            "SELECT file_id, size, data, outboard, last_accessed FROM blobs WHERE cid = $1",
        )
        .bind(pinned_cid.to_string())
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    let intact = pinned_row().await;
    assert_eq!(intact.1, pinned.len() as i64);
    let intact_id = uuid::Uuid::parse_str(&intact.0).unwrap();
    assert_eq!(intact.2.as_deref(), Some(intact_id.as_bytes().as_slice()));
    assert!(!intact.3.is_empty());
    assert_eq!(intact.3, crate::blob::bao::compute_outboard(&pinned));
    assert_eq!(intact.4, 123);
    // Give the retry distinguishable metadata AND bytes to preserve on rollback.
    sqlx::query("UPDATE blobs SET outboard = $1 WHERE cid = $2")
        .bind(Vec::<u8>::new())
        .bind(pinned_cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    let before = pinned_row().await;
    let pinned_path = blob_dir.join(&before.0);
    let damaged = vec![75u8; pinned.len()];
    std::fs::write(&pinned_path, &damaged).unwrap();

    // Both write statements and the file publication finish, but the guard's
    // foreign key is checked only at COMMIT.
    db.pool
        .execute("CREATE TABLE blob_put_parent (cid TEXT PRIMARY KEY)")
        .await
        .unwrap();
    db.pool
        .execute(
            "CREATE TABLE blob_put_guard (
                 cid TEXT REFERENCES blob_put_parent(cid) DEFERRABLE INITIALLY DEFERRED
             )",
        )
        .await
        .unwrap();
    if backend.is_sqlite() {
        db.pool
            .execute(
                "CREATE TRIGGER reject_blob_insert AFTER INSERT ON blobs
            BEGIN INSERT INTO blob_put_guard VALUES (NEW.cid); END",
            )
            .await
            .unwrap();
        db.pool
            .execute(
                "CREATE TRIGGER reject_blob_update AFTER UPDATE ON blobs
            BEGIN INSERT INTO blob_put_guard VALUES (NEW.cid); END",
            )
            .await
            .unwrap();
    } else {
        db.pool
            .execute(
                "CREATE FUNCTION guard_blob_put() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN INSERT INTO blob_put_guard VALUES (NEW.cid); RETURN NEW; END $$",
            )
            .await
            .unwrap();
        db.pool
            .execute(
                "CREATE TRIGGER reject_blob_put AFTER INSERT OR UPDATE ON blobs
            FOR EACH ROW EXECUTE FUNCTION guard_blob_put()",
            )
            .await
            .unwrap();
    }
    for (cid, bytes) in [(&fresh_cid, &fresh), (&pinned_cid, &pinned)] {
        let error = backend.put_blob(cid, bytes.clone()).await.unwrap_err();
        assert!(
            matches!(&error, crate::Error::Backend(e) if matches!(e.as_ref(),
                BackendError::SqlxError { reason, source: Some(source) }
                if reason.starts_with("Failed to commit blob put:")
                    && source.as_database_error().is_some_and(|e| e.is_foreign_key_violation()))),
            "{cid}: {error}"
        );
    }

    db.close_backend(backend).await;
    let reopened = db.open().await.unwrap().with_blob_dir(&blob_dir);
    assert!(!reopened.has_blob(&fresh_cid).await.unwrap());
    assert_eq!(reopened.get_blob(&fresh_cid).await.unwrap(), None);
    assert_eq!(std::fs::read(&pinned_path).unwrap(), damaged);
    assert!(matches!(reopened.get_blob(&pinned_cid).await,
        Err(crate::Error::Backend(e)) if matches!(*e, BackendError::BlobHashMismatch { .. })));
    assert_eq!(pinned_row().await, before);
    let guard_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blob_put_guard")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(guard_rows, 0);
    assert_eq!(
        reopened.pinned_cids().await.unwrap(),
        [pinned_cid.clone()].into_iter().collect()
    );
    assert_eq!(
        reopened.pinned_size_by_user("owner").await.unwrap(),
        pinned.len() as u64
    );

    // The old generation remains; any orphan belongs to a failed publication.
    let files: Vec<_> = std::fs::read_dir(&blob_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    let mut orphan_bytes = Vec::new();
    for path in files.iter().filter(|path| **path != pinned_path) {
        assert!(uuid::Uuid::parse_str(path.file_name().unwrap().to_str().unwrap()).is_ok());
        orphan_bytes.push(std::fs::read(path).unwrap());
    }
    assert!(orphan_bytes.len() <= 2);
    assert!(
        orphan_bytes
            .iter()
            .all(|bytes| bytes == &fresh || bytes == &pinned)
    );

    for (cid, bytes) in [(&fresh_cid, &fresh), (&pinned_cid, &pinned)] {
        sqlx::query("INSERT INTO blob_put_parent VALUES ($1)")
            .bind(cid.to_string())
            .execute(&db.pool)
            .await
            .unwrap();
        reopened.put_blob(cid, bytes.clone()).await.unwrap();
        assert_eq!(
            reopened.get_blob(cid).await.unwrap().as_deref(),
            Some(bytes.as_slice())
        );
    }
    let repaired = pinned_row().await;
    assert_ne!(repaired.0, intact.0);
    assert_eq!(
        (&repaired.1, &repaired.3, &repaired.4),
        (&intact.1, &intact.3, &intact.4)
    );
    let repaired_id = uuid::Uuid::parse_str(&repaired.0).unwrap();
    assert_eq!(
        repaired.2.as_deref(),
        Some(repaired_id.as_bytes().as_slice())
    );
    assert!(!pinned_path.exists());
    assert_eq!(std::fs::read(blob_dir.join(repaired.0)).unwrap(), pinned);
    assert_eq!(
        reopened.pinned_cids().await.unwrap(),
        [pinned_cid].into_iter().collect()
    );
    db.close_backend(reopened).await;
    db.cleanup().await;
}

#[tokio::test]
async fn sql_blob_ambiguous_file_owner_refuses_repair_delete_and_gc() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let engine = db.open().await.unwrap().with_blob_dir(dir.path());
    let (instance, admin) =
        crate::Instance::create_backend(Box::new(engine), crate::NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let engine = instance.backend().local_engine().unwrap();
    let peer_bytes = vec![81; 40_000];
    let peer = instance.put_blob(peer_bytes.clone()).await.unwrap();
    let retry_bytes = vec![82; 40_000];
    let target = instance.put_blob(retry_bytes.clone()).await.unwrap();
    engine.pin_blob("owner", "db", &peer).await.unwrap();
    let peer_file: String = sqlx::query_scalar("SELECT file_id FROM blobs WHERE cid = $1")
        .bind(peer.to_string())
        .fetch_one(&db.pool)
        .await
        .unwrap();
    // Copy both fields so the canonical duplicate passes the local witness
    // check but still fails the same-database duplicate check.
    for target_file in [peer_file.clone(), format!("{{{peer_file}}}")] {
        sqlx::query("UPDATE blobs SET file_id = $1, data = (SELECT data FROM blobs WHERE cid = $3) WHERE cid = $2")
            .bind(&target_file)
            .bind(target.to_string())
            .bind(peer.to_string())
            .execute(&db.pool)
            .await
            .unwrap();
        for operation in ["retry", "delete", "gc"] {
            let result = match operation {
                "retry" => instance.put_blob(retry_bytes.clone()).await.map(|_| ()),
                "delete" => engine.delete_blob(&target).await.map(|_| ()),
                _ => instance
                    .gc_blobs(crate::GcOptions {
                        max_total_bytes: Some(0),
                        min_age_ms: 0,
                    })
                    .await
                    .map(|_| ()),
            };
            assert!(
                matches!(result, Err(crate::Error::Backend(e))
                if matches!(*e, BackendError::StateInconsistency { .. })),
                "{operation}"
            );
            assert_eq!(
                engine.get_blob(&peer).await.unwrap().as_deref(),
                Some(peer_bytes.as_slice())
            );
            assert!(engine.pinned_cids().await.unwrap().contains(&peer));
        }
        let actual: String = sqlx::query_scalar("SELECT file_id FROM blobs WHERE cid = $1")
            .bind(target.to_string())
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(actual, target_file);
    }
    // A canonical target can also be ambiguous when the other row uses an alias.
    sqlx::query("UPDATE blobs SET file_id = $1 WHERE cid = $2")
        .bind(format!("urn:uuid:{peer_file}"))
        .bind(peer.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE blobs SET file_id = $1 WHERE cid = $2")
        .bind(&peer_file)
        .bind(target.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(engine.delete_blob(&target).await.is_err());
    assert_eq!(
        std::fs::read(dir.path().join(peer_file)).unwrap(),
        peer_bytes
    );
    drop(admin);
    drop(instance);
    db.cleanup().await;
}

#[tokio::test]
async fn sql_blob_generation_switch_keeps_readers_and_independent_database_live() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let other_db = TestDatabase::new().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let backend = db.open().await.unwrap().with_blob_dir(dir.path());
    let other = other_db.open().await.unwrap().with_blob_dir(dir.path());
    let bytes = vec![87; 40_000];
    let cid = crate::ID::from_bytes(&bytes);
    backend.put_blob(&cid, bytes.clone()).await.unwrap();
    other.put_blob(&cid, bytes.clone()).await.unwrap();

    let read = async {
        for _ in 0..8 {
            assert_eq!(
                backend.get_blob(&cid).await.unwrap().as_deref(),
                Some(bytes.as_slice())
            );
        }
    };
    let retry = async {
        for _ in 0..4 {
            backend.put_blob(&cid, bytes.clone()).await.unwrap();
        }
    };
    tokio::join!(read, retry);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    assert!(backend.delete_blob(&cid).await.unwrap());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    assert_eq!(other.get_blob(&cid).await.unwrap(), Some(bytes));
    db.close_backend(backend).await;
    db.cleanup().await;
    other_db.close_backend(other).await;
    other_db.cleanup().await;
}

#[tokio::test]
async fn sql_blob_cross_database_owner_refuses_repair() {
    check_cross_database_file_owner("repair").await;
}

#[tokio::test]
async fn sql_blob_cross_database_owner_refuses_delete() {
    check_cross_database_file_owner("delete").await;
}

#[tokio::test]
async fn sql_blob_cross_database_owner_refuses_gc() {
    check_cross_database_file_owner("gc").await;
}

async fn check_cross_database_file_owner(operation: &str) {
    let Some(peer_db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let peer = peer_db.open().await.unwrap().with_blob_dir(dir.path());
    let bytes = vec![88; 40_000];
    let cid = crate::ID::from_bytes(&bytes);
    peer.put_blob(&cid, bytes.clone()).await.unwrap();
    peer.pin_blob("owner", "db", &cid).await.unwrap();
    peer_db.close_backend(peer).await;
    let peer_file: String = sqlx::query_scalar("SELECT file_id FROM blobs WHERE cid = $1")
        .bind(cid.to_string())
        .fetch_one(&peer_db.pool)
        .await
        .unwrap();
    // Keep the peer on disk, not connected, while exercising the target.
    peer_db.pool.close().await;

    let db = TestDatabase::new().await.unwrap();
    let engine = db.open().await.unwrap().with_blob_dir(dir.path());
    engine.put_blob(&cid, bytes.clone()).await.unwrap();
    db.close_backend(engine).await;
    sqlx::query("UPDATE blobs SET file_id = $1 WHERE cid = $2")
        .bind(&peer_file)
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();

    let engine = db.open().await.unwrap().with_blob_dir(dir.path());
    let (instance, admin) =
        crate::Instance::create_backend(Box::new(engine), crate::NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let engine = instance.backend().local_engine().unwrap();
    let result = match operation {
        "repair" => instance.put_blob(bytes.clone()).await.map(|_| ()),
        "delete" => engine.delete_blob(&cid).await.map(|_| ()),
        "gc" => instance
            .gc_blobs(crate::GcOptions {
                max_total_bytes: Some(0),
                min_age_ms: 0,
            })
            .await
            .map(|_| ()),
        _ => unreachable!(),
    };
    let target_file: Option<String> =
        sqlx::query_scalar("SELECT file_id FROM blobs WHERE cid = $1")
            .bind(cid.to_string())
            .fetch_optional(&db.pool)
            .await
            .unwrap();
    drop(engine);
    drop(admin);
    drop(instance);
    db.cleanup().await;

    let peer = peer_db.open().await.unwrap().with_blob_dir(dir.path());
    let peer_bytes = peer.get_blob(&cid).await;
    let pinned = peer.pinned_cids().await.unwrap();
    peer_db.close_backend(peer).await;
    peer_db.cleanup().await;
    assert_eq!(peer_bytes.unwrap(), Some(bytes));
    assert!(pinned.contains(&cid));
    assert_eq!(target_file, Some(peer_file));
    assert!(matches!(result, Err(crate::Error::Backend(e))
        if matches!(*e, BackendError::StateInconsistency { .. })));
}

#[tokio::test]
async fn sql_blob_inline_uuid_is_not_file_owner_for_repair() {
    check_inline_uuid_file_owner("repair").await;
}

#[tokio::test]
async fn sql_blob_inline_uuid_is_not_file_owner_for_delete() {
    check_inline_uuid_file_owner("delete").await;
}

#[tokio::test]
async fn sql_blob_inline_uuid_is_not_file_owner_for_gc() {
    check_inline_uuid_file_owner("gc").await;
}

async fn check_inline_uuid_file_owner(operation: &str) {
    let Some(peer_db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let peer = peer_db.open().await.unwrap().with_blob_dir(dir.path());
    let peer_bytes = vec![90; 40_000];
    let peer_cid = crate::ID::from_bytes(&peer_bytes);
    peer.put_blob(&peer_cid, peer_bytes.clone()).await.unwrap();
    peer.pin_blob("owner", "db", &peer_cid).await.unwrap();
    peer_db.close_backend(peer).await;
    let peer_file: String = sqlx::query_scalar("SELECT file_id FROM blobs WHERE cid = $1")
        .bind(peer_cid.to_string())
        .fetch_one(&peer_db.pool)
        .await
        .unwrap();
    peer_db.pool.close().await;

    let db = TestDatabase::new().await.unwrap();
    let engine = db.open().await.unwrap().with_blob_dir(dir.path());
    let (instance, admin) =
        crate::Instance::create_backend(Box::new(engine), crate::NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let engine = instance.backend().local_engine().unwrap();
    let inline = uuid::Uuid::parse_str(&peer_file)
        .unwrap()
        .as_bytes()
        .to_vec();
    let target = instance.put_blob(inline.clone()).await.unwrap();
    assert_ne!(target, peer_cid);
    let inline_file: Option<String> =
        sqlx::query_scalar("SELECT file_id FROM blobs WHERE cid = $1")
            .bind(target.to_string())
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(inline_file, None);
    sqlx::query("UPDATE blobs SET file_id = $1 WHERE cid = $2")
        .bind(&peer_file)
        .bind(target.to_string())
        .execute(&db.pool)
        .await
        .unwrap();

    let read_target = || {
        sqlx::query_as::<_, (String, i64, Vec<u8>, Vec<u8>, i64)>(
            "SELECT file_id, size, data, outboard, last_accessed FROM blobs WHERE cid = $1",
        )
        .bind(target.to_string())
        .fetch_optional(&db.pool)
    };
    let before = read_target().await.unwrap().unwrap();
    assert_eq!(before.2, inline);
    let result = match operation {
        "repair" => instance.put_blob(inline).await.map(|_| ()),
        "delete" => engine.delete_blob(&target).await.map(|_| ()),
        "gc" => instance
            .gc_blobs(crate::GcOptions {
                max_total_bytes: Some(0),
                min_age_ms: 0,
            })
            .await
            .map(|_| ()),
        _ => unreachable!(),
    };
    let after = read_target().await.unwrap();
    drop(engine);
    drop(admin);
    drop(instance);
    db.cleanup().await;

    let peer = peer_db.open().await.unwrap().with_blob_dir(dir.path());
    let actual = peer.get_blob(&peer_cid).await;
    let pinned = peer.pinned_cids().await.unwrap();
    peer_db.close_backend(peer).await;
    peer_db.cleanup().await;

    assert!(
        matches!(&result, Err(crate::Error::Backend(e))
            if matches!(**e, BackendError::StateInconsistency { .. })),
        "{operation} accepted inline bytes as a file ownership witness: {result:?}"
    );
    assert_eq!(after, Some(before));
    assert_eq!(actual.unwrap(), Some(peer_bytes));
    assert!(pinned.contains(&peer_cid));
}

#[tokio::test]
async fn sql_blob_delayed_publication_gets_fresh_gc_grace() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let engine = db.open().await.unwrap().with_blob_dir(dir.path());
    let sqlite = engine.is_sqlite();
    let clock = std::sync::Arc::new(crate::FixedClock::new(1_000));
    let (instance, admin) = crate::Instance::create_backend_with_clock(
        Box::new(engine),
        clock.clone(),
        crate::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let _hold = clock.hold();
    let blocker = if sqlite {
        db.pool.begin_with("BEGIN IMMEDIATE").await.unwrap()
    } else {
        let mut tx = db.pool.begin().await.unwrap();
        tx.execute("LOCK TABLE blobs IN SHARE MODE").await.unwrap();
        tx
    };
    let bytes = vec![89; 40_000];
    let mut put = Box::pin(instance.put_blob(bytes.clone()));
    // Enter the put while SQL cannot write. Advance time before allowing it
    // to make the file durable and commit its row.
    assert!(futures_util::poll!(&mut put).is_pending());
    clock.advance(10_000);
    blocker.rollback().await.unwrap();
    let cid = put.await.unwrap();
    let report = instance
        .gc_blobs(crate::GcOptions {
            max_total_bytes: Some(0),
            min_age_ms: 1_000,
        })
        .await
        .unwrap();
    let actual = instance.get_blob_local(&cid).await.unwrap();
    drop(admin);
    drop(instance);
    db.cleanup().await;
    assert_eq!(report.evicted_count, 0, "fresh put lost its grace window");
    assert_eq!(actual, Some(bytes));
}

#[tokio::test]
async fn sql_blob_instance_stamp_failure_rolls_back_publication() {
    check_blob_instance_stamp_failure(false).await;
}

#[tokio::test]
async fn sql_blob_instance_suppressed_stamp_rolls_back_publication() {
    check_blob_instance_stamp_failure(true).await;
}

async fn check_blob_instance_stamp_failure(suppress: bool) {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let engine = db.open().await.unwrap().with_blob_dir(dir.path());
    let sqlite = engine.is_sqlite();
    let (instance, admin) =
        crate::Instance::create_backend(Box::new(engine), crate::NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let engine = instance.backend().local_engine().unwrap();
    let bytes = vec![91; 40_000];
    let cid = instance.put_blob(bytes.clone()).await.unwrap();
    engine.pin_blob("owner", "db", &cid).await.unwrap();
    engine.touch_blob_accessed(&cid, 123).await.unwrap();
    let row = async || {
        sqlx::query_as::<_, (String, i64, Vec<u8>)>(
            "SELECT file_id, last_accessed, outboard FROM blobs WHERE cid = $1",
        )
        .bind(cid.to_string())
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    let (file, _, _) = row().await;
    let path = dir.path().join(file);
    let damaged = vec![92; bytes.len()];
    std::fs::write(&path, &damaged).unwrap();
    sqlx::query("UPDATE blobs SET outboard = $1 WHERE cid = $2")
        .bind(Vec::<u8>::new())
        .bind(cid.to_string())
        .execute(&db.pool)
        .await
        .unwrap();
    let before = row().await;
    install_blob_stamp_fault(&db, sqlite, suppress).await;
    let fresh = vec![93; 40_000];
    let fresh_id = crate::ID::from_bytes(&fresh);
    for input in [fresh, bytes.clone()] {
        let error = instance.put_blob(input).await.unwrap_err();
        let expected = if suppress {
            "blob publication stamp"
        } else {
            "refused blob stamp"
        };
        assert!(error.to_string().contains(expected), "{error}");
    }
    assert!(!engine.has_blob(&fresh_id).await.unwrap());
    engine.touch_blob_accessed(&fresh_id, 456).await.unwrap();
    assert_eq!(row().await, before);
    assert_eq!(std::fs::read(path).unwrap(), damaged);
    assert!(engine.pinned_cids().await.unwrap().contains(&cid));
    engine.put_blob(&cid, bytes.clone()).await.unwrap();
    assert_eq!(row().await.1, 123, "raw puts do not stamp recency");
    assert_eq!(engine.get_blob(&cid).await.unwrap(), Some(bytes));
    drop(admin);
    drop(instance);
    db.cleanup().await;
}

#[tokio::test]
async fn sql_blob_verified_reads_reject_suppressed_stamp() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let engine = db.open().await.unwrap().with_blob_dir(dir.path());
    let sqlite = engine.is_sqlite();
    let (instance, admin) =
        crate::Instance::create_backend(Box::new(engine), crate::NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let bytes = vec![94; 40_000];
    let cid = instance.put_blob(bytes.clone()).await.unwrap();
    let engine = instance.backend().local_engine().unwrap();
    engine.touch_blob_accessed(&cid, 123).await.unwrap();
    assert_eq!(
        instance.get_blob_local(&cid).await.unwrap(),
        Some(bytes.clone())
    );
    assert_eq!(
        instance.get_blob_range(&cid, 30..45).await.unwrap(),
        Some(bytes[30..45].to_vec())
    );
    engine.touch_blob_accessed(&cid, 123).await.unwrap();
    install_blob_stamp_fault(&db, sqlite, true).await;
    let whole = instance.get_blob_local(&cid).await;
    let range = instance.get_blob_range(&cid, 30..45).await;
    let stamp = engine.all_blob_meta().await.unwrap()[0].last_accessed;
    drop(engine);
    drop(admin);
    drop(instance);
    db.cleanup().await;
    for (path, result) in [("whole", whole), ("range", range)] {
        assert!(
            matches!(&result, Err(error) if error.to_string().contains("blob read stamp")),
            "{path} verified read did not fail with a stamp error (success: {})",
            result.is_ok()
        );
    }
    assert_eq!(stamp, 123);
}

async fn install_blob_stamp_fault(db: &TestDatabase, sqlite: bool, suppress: bool) {
    // Fault only the timestamp mutation, not raw backend publication.
    if sqlite {
        db.pool
            .execute(if suppress {
                "CREATE TRIGGER forbid_stamp BEFORE UPDATE OF last_accessed ON blobs
            BEGIN SELECT RAISE(IGNORE); END"
            } else {
                "CREATE TRIGGER forbid_stamp BEFORE UPDATE OF last_accessed ON blobs
            BEGIN SELECT RAISE(ABORT, 'refused blob stamp'); END"
            })
            .await
            .unwrap();
    } else {
        db.pool
            .execute(if suppress {
                "CREATE FUNCTION forbid_stamp() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RETURN NULL; END $$"
            } else {
                "CREATE FUNCTION forbid_stamp() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'refused blob stamp'; END $$"
            })
            .await
            .unwrap();
        db.pool
            .execute(
                "CREATE TRIGGER forbid_stamp BEFORE UPDATE OF last_accessed ON blobs
            FOR EACH ROW EXECUTE FUNCTION forbid_stamp()",
            )
            .await
            .unwrap();
    }
}

include!("mainline_v4.rs");

/// Literal mainline SQL4 (not a renamed blob candidate) retains native opaque
/// credentials, verified frontiers, Entries and authoritative Store records.
#[tokio::test]
async fn blob_mainline_v4_migration_preserves_authority_and_credentials() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let blob_type = if db.url.starts_with("sqlite:") {
        "BLOB"
    } else {
        "BYTEA"
    };
    for statement in MAINLINE_V4_CREATE_TABLES
        .iter()
        .chain(MAINLINE_V4_CREATE_STORE_STATE_TABLES)
    {
        db.pool
            .execute(sqlx::AssertSqlSafe(
                statement
                    .replace("BYTEA", blob_type)
                    .replace("BLOB", blob_type),
            ))
            .await
            .unwrap();
    }
    db.pool
        .execute("INSERT INTO schema_version VALUES (4)")
        .await
        .unwrap();
    let request = verification_fixture_rows(&db).await;
    // Credential bytes belong to the native backend, not the Entry DAG.
    let credentials = b"opaque mainline encrypted account bundle".to_vec();
    sqlx::query("INSERT INTO local_accounts (name, data) VALUES ($1, $2)")
        .bind("account-state:mainline")
        .bind(&credentials)
        .execute(&db.pool)
        .await
        .unwrap();
    db.pool
        .execute("UPDATE store_state_namespaces SET size_bytes = 13, last_access_tick = 9000")
        .await
        .unwrap();
    // SQLite's separate cache intentionally discards old Derived rows on open;
    // authoritative namespaces and their accounting must remain byte-verbatim.
    let mut before = db.content().await;
    before.namespaces.retain(|row| row.0 != "unlinked-parent");
    before.records.retain(|row| row.0 != "unlinked-parent");
    if db.url.starts_with("sqlite:") {
        before.namespaces.retain(|row| row.0 == "authority-parent");
        before.records.retain(|row| row.0 == "authority-parent");
        db.pool.execute("CREATE TRIGGER forbid_blob_repair BEFORE DELETE ON verified_tips BEGIN SELECT RAISE(ABORT, 'unexpected blob migration repair'); END").await.unwrap();
    } else {
        db.pool.execute("CREATE FUNCTION forbid_blob_repair() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'unexpected blob migration repair'; END $$").await.unwrap();
        db.pool.execute("CREATE TRIGGER forbid_blob_repair BEFORE DELETE ON verified_tips FOR EACH ROW EXECUTE FUNCTION forbid_blob_repair()").await.unwrap();
    }
    for _ in 0..2 {
        let backend = db.open().await.unwrap();
        assert_eq!(db.versions().await, [(SCHEMA_VERSION,)]);
        assert_eq!(db.content().await, before);
        assert_eq!(
            backend
                .local_account_record("account-state:mainline")
                .await
                .unwrap(),
            Some(credentials.clone())
        );
        let counters: Vec<(i64, i64)> = sqlx::query_as("SELECT size_bytes, last_access_tick FROM store_state_namespaces WHERE namespace_id = 'authority-parent'")
            .fetch_all(&db.pool).await.unwrap();
        assert_eq!(
            counters,
            [(13, 9000)],
            "SQL4 migration must not backfill counters"
        );
        assert!(
            !backend
                .verified_snapshot(&request.database)
                .await
                .unwrap()
                .is_empty()
        );
        let cid = crate::ID::from_bytes(b"new mainline blob");
        backend
            .put_blob(&cid, b"new mainline blob".to_vec())
            .await
            .unwrap();
        assert_eq!(
            backend.get_blob(&cid).await.unwrap(),
            Some(b"new mainline blob".to_vec())
        );
        db.close_backend(backend).await;
    }
    db.cleanup().await;
}

type BlobRow = (
    String,
    i64,
    Option<String>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    i64,
);

#[tokio::test]
async fn blob_experimental_sql5_refused_without_mutation() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    let data = b"unsupported experimental candidate bytes".to_vec();
    let cid = crate::ID::from_bytes(&data);
    backend.put_blob(&cid, data.clone()).await.unwrap();
    backend
        .pin_blob("candidate", "database", &cid)
        .await
        .unwrap();
    db.close_backend(backend).await;
    // The unmerged blob SQL5 layout stores blobs and native accounts, but
    // has no non-Failed frontier. The number alone does not identify it.
    db.pool.execute("DROP TABLE non_failed_tips").await.unwrap();
    db.pool
        .execute("UPDATE schema_version SET version = 5")
        .await
        .unwrap();
    let catalog = db.catalog().await;
    let content = db.content().await;
    let blobs: Vec<BlobRow> = sqlx::query_as(
        "SELECT cid, size, file_id, data, outboard, last_accessed FROM blobs ORDER BY cid",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    let pins: Vec<(String, String, String)> =
        sqlx::query_as("SELECT user_id, database_id, blob_cid FROM blob_pins ORDER BY 1, 2, 3")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    let file = db
        ._directory
        .as_ref()
        .map(|dir| dir.path().join("schema.db"));
    let file_before = file.as_ref().map(|path| std::fs::read(path).unwrap());
    let error = match db.open().await {
        Ok(backend) => {
            db.close_backend(backend).await;
            panic!("experimental blob SQL5 was accepted");
        }
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("unsupported experimental blob layout"),
        "{error}"
    );
    assert_eq!(db.catalog().await, catalog);
    assert_eq!(db.content().await, content);
    assert_eq!(db.versions().await, [(5,)]);
    let after: Vec<BlobRow> = sqlx::query_as(
        "SELECT cid, size, file_id, data, outboard, last_accessed FROM blobs ORDER BY cid",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(after, blobs);
    let after: Vec<(String, String, String)> =
        sqlx::query_as("SELECT user_id, database_id, blob_cid FROM blob_pins ORDER BY 1, 2, 3")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(after, pins);
    if let Some(file) = file {
        assert_eq!(std::fs::read(file).unwrap(), file_before.unwrap());
    }
    db.cleanup().await;
}

#[tokio::test]
async fn blob_experimental_sql6_through_sql8_refused_before_layout_changes() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    // Unlike mainline v6, the candidate already has blob tables, even if empty.
    let backend = db.open().await.unwrap();
    db.close_backend(backend).await;
    let before = db.catalog().await;
    for (version, expected_error) in [
        (6_i64, "unsupported experimental blob layout"),
        (7, "unsupported experimental blob layout"),
        (8, "Unsupported SQL schema version 8"),
    ] {
        sqlx::query("UPDATE schema_version SET version = $1")
            .bind(version)
            .execute(&db.pool)
            .await
            .unwrap();
        let error = match db.open().await {
            Ok(backend) => {
                db.close_backend(backend).await;
                panic!("experimental blob SQL v{version} was accepted");
            }
            Err(error) => error,
        };
        assert!(error.to_string().contains(expected_error), "{error}");
        assert_eq!(db.versions().await, [(version,)]);
        assert_eq!(db.catalog().await, before);
    }
    db.cleanup().await;
}

#[tokio::test]
async fn blob_missing_required_index_ancestry_refuses_without_writes() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    db.close_backend(backend).await;
    db.pool
        .execute("DROP TABLE verified_index_parents")
        .await
        .unwrap();
    let content = db.content().await;
    for version in [SCHEMA_VERSION, 9, 7] {
        if version == 9 {
            db.pool.execute("DROP TABLE blob_pins").await.unwrap();
            db.pool.execute("DROP TABLE blobs").await.unwrap();
        }
        sqlx::query("UPDATE schema_version SET version = $1")
            .bind(version)
            .execute(&db.pool)
            .await
            .unwrap();
        let catalog = db.catalog().await;
        let error = match db.open().await {
            Ok(backend) => {
                db.close_backend(backend).await;
                panic!("SQL v{version} opened without required ancestry");
            }
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("missing columns in verified_index_parents"),
            "{error}"
        );
        assert_eq!(db.versions().await, [(version,)]);
        assert_eq!(db.catalog().await, catalog);
        assert_eq!(db.content().await, content);
    }
    db.cleanup().await;
}

#[tokio::test]
async fn blob_upgrade_refuses_v9_missing_verified_store_frontier() {
    let Some(db) = TestDatabase::new().await else {
        return;
    };
    let backend = db.open().await.unwrap();
    db.populate(&backend).await;
    db.close_backend(backend).await;
    for statement in [
        "DROP TABLE blob_pins",
        "DROP TABLE blobs",
        "DROP TABLE verified_store_tips",
        "UPDATE schema_version SET version = 9",
    ] {
        db.pool.execute(statement).await.unwrap();
    }
    let catalog = db.catalog().await;
    let content = db.content().await;
    let error = match db.open().await {
        Ok(backend) => {
            db.close_backend(backend).await;
            panic!("SQL v9 opened without its retained Store frontier");
        }
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("missing columns in verified_store_tips"),
        "{error}"
    );
    assert_eq!(db.versions().await, [(9,)]);
    assert_eq!(db.catalog().await, catalog);
    assert_eq!(db.content().await, content);
    db.cleanup().await;
}
