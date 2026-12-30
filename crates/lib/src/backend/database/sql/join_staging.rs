//! Disposable native test fixture, never opened as history or as a Store cache.
//! The quota covers retained canonical body bytes across attempts, not SQLite overhead.

use std::{io::Read, path::Path};

use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};

use super::SqlxResultExt;
use crate::{AccountSession, Entry, Result, entry::ID};

pub(crate) struct Spool {
    db: SqliteConnection,
    quota: u32,
}

pub(crate) struct Attempt {
    pub(crate) id: i64,
    tree: ID,
}

impl Attempt {
    pub(crate) fn tree(&self) -> &ID {
        &self.tree
    }
}

impl Spool {
    pub(crate) async fn open(path: &Path, quota: u32) -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .foreign_keys(true);
        let mut db = SqliteConnection::connect_with(&options)
            .await
            .sql_context("open private fixture")?;
        sqlx::raw_sql(
            "CREATE TABLE IF NOT EXISTS attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, login TEXT NOT NULL, tree TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS blocks (
                attempt INTEGER NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
                cid TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(attempt, cid)
             );",
        )
        .execute(&mut db)
        .await
        .sql_context("initialize private fixture")?;
        Ok(Self { db, quota })
    }

    pub(crate) async fn begin(&mut self, user: &AccountSession, tree: &ID) -> Result<Attempt> {
        let id = sqlx::query_scalar("INSERT INTO attempts(login, tree) VALUES (?, ?) RETURNING id")
            .bind(user.login_id())
            .bind(tree.to_string())
            .fetch_one(&mut self.db)
            .await
            .sql_context("start private attempt")?;
        Ok(Attempt {
            id,
            tree: tree.clone(),
        })
    }

    pub(crate) async fn resume(
        &mut self,
        user: &AccountSession,
        tree: &ID,
        id: i64,
    ) -> Result<Option<Attempt>> {
        let row = sqlx::query("SELECT id FROM attempts WHERE id = ? AND login = ? AND tree = ?")
            .bind(id)
            .bind(user.login_id())
            .bind(tree.to_string())
            .fetch_optional(&mut self.db)
            .await
            .sql_context("resume private attempt")?;
        Ok(row.map(|_| Attempt {
            id,
            tree: tree.clone(),
        }))
    }

    pub(crate) async fn get(&mut self, attempt: &Attempt, cid: &ID) -> Result<Option<Vec<u8>>> {
        sqlx::query_scalar("SELECT body FROM blocks WHERE attempt = ? AND cid = ?")
            .bind(attempt.id)
            .bind(cid.to_string())
            .fetch_optional(&mut self.db)
            .await
            .sql_context("read private block")
    }

    // Restart restores bytes, never decisions. Check the retained mapping again
    // before replaying this small fixture into a disposable verifier.
    pub(crate) async fn entries(&mut self, attempt: &Attempt) -> Result<Vec<Entry>> {
        let rows: Vec<(String, Vec<u8>)> =
            sqlx::query_as("SELECT cid, body FROM blocks WHERE attempt = ?")
                .bind(attempt.id)
                .fetch_all(&mut self.db)
                .await
                .sql_context("read private attempt")?;
        rows.into_iter()
            .map(|(cid, body)| {
                let entry = Self::decode(attempt, &body)?;
                if entry.id_ref().to_string() != cid {
                    return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
                }
                Ok(entry)
            })
            .collect()
    }

    fn decode(attempt: &Attempt, body: &[u8]) -> Result<Entry> {
        let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidData);
        let entry: Entry = serde_ipld_dagcbor::from_slice(body).map_err(|_| invalid())?;
        entry.validate()?;
        if !entry.in_tree(&attempt.tree) || entry.to_dagcbor()? != body {
            return Err(invalid().into());
        }
        Ok(entry)
    }

    /// Read one declared body. A short read leaves no durable prefix. Identity and
    /// encoding checks are not signature verification or permission to publish.
    pub(crate) async fn receive(
        &mut self,
        attempt: &Attempt,
        cid: &ID,
        len: u32,
        mut input: impl Read,
    ) -> Result<()> {
        let full = || std::io::Error::from(std::io::ErrorKind::QuotaExceeded);
        if len > self.quota {
            return Err(full().into());
        }
        let mut body = vec![0; len as usize];
        input.read_exact(&mut body)?;
        if ID::from_dagcbor_bytes(&body) != *cid {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
        }
        Self::decode(attempt, &body)?;
        if self.get(attempt, cid).await?.is_some() {
            return Ok(());
        }
        // Charge and insert together, including after reopening with a cold process.
        let inserted = sqlx::query(
            "INSERT INTO blocks(attempt, cid, body)
             SELECT ?, ?, ? WHERE (SELECT COALESCE(SUM(length(body)), 0) FROM blocks) <= ?",
        )
        .bind(attempt.id)
        .bind(cid.to_string())
        .bind(body)
        .bind(i64::from(self.quota - len))
        .execute(&mut self.db)
        .await
        .sql_context("retain private block")?;
        if inserted.rows_affected() == 0 {
            return Err(full().into());
        }
        Ok(())
    }

    pub(crate) async fn is_empty(&mut self) -> Result<bool> {
        sqlx::query_scalar(
            "SELECT NOT EXISTS(SELECT 1 FROM blocks) AND NOT EXISTS(SELECT 1 FROM attempts)",
        )
        .fetch_one(&mut self.db)
        .await
        .sql_context("inspect private cleanup")
    }

    pub(crate) async fn cancel(&mut self, attempt: Attempt) -> Result<()> {
        sqlx::query("DELETE FROM attempts WHERE id = ?")
            .bind(attempt.id)
            .execute(&mut self.db)
            .await
            .sql_context("remove private attempt")?;
        Ok(())
    }
}
