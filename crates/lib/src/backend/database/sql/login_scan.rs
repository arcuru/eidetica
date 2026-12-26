//! Row adapters for scanning a login directory in the caller's locked transaction.

use sqlx::{
    Any, Row, Transaction,
    any::{AnyArguments, AnyRow},
    query::Query,
};

use super::{DbKind, SqlxResultExt};
use crate::{
    Result,
    account::{
        AccountError,
        local_logins::directory::{self, Directory, decode},
    },
};

pub(super) async fn scan(
    tx: &mut Transaction<'_, Any>,
    kind: DbKind,
    new_id: Option<&str>,
) -> Result<()> {
    match kind {
        DbKind::Sqlite => {
            let encoding: String = sqlx::query_scalar("PRAGMA encoding")
                .fetch_one(&mut **tx)
                .await
                .sql_context("Read SQLite login directory encoding")?;
            let encoding = match encoding.as_str() {
                "UTF-8" => Encoding::Utf8,
                "UTF-16le" => Encoding::Utf16Le,
                "UTF-16be" => Encoding::Utf16Be,
                _ => return Err(AccountError::InvalidLocalState.into()),
            };
            directory::scan(&mut SqliteDirectory { tx, encoding }, new_id).await
        }
        DbKind::Postgres => directory::scan(&mut PostgresDirectory { tx }, new_id).await,
    }
}

// LIMIT 1, FETCH 1 and point lookups bound SQLx to one row per command. Drain
// the result before issuing any other query on this connection.
async fn fetch_row<'q>(
    tx: &mut Transaction<'_, Any>,
    query: Query<'q, Any, AnyArguments>,
) -> Result<Option<AnyRow>> {
    let mut rows = query
        .fetch_all(&mut **tx)
        .await
        .sql_context("Read login directory row")?;
    if rows.len() > 1 {
        return Err(AccountError::InvalidLocalState.into());
    }
    Ok(rows.pop())
}

// Compare raw prefixes in the file's encoding. Also recognize ASCII BLOB
// impostors so they are refused rather than skipped in UTF-16 databases.
macro_rules! sqlite_login_prefix {
    () => {
        "(substr(CAST(name AS BLOB),1,length(CAST('login:' AS BLOB)))=CAST('login:' AS BLOB) OR (typeof(name)='blob' AND substr(name,1,6)=x'6c6f67696e3a'))"
    };
}

// LIMIT applies to physical rows; seek by rowid and never project opaque data.
macro_rules! sqlite_select_row {
    ($where:literal) => {
        concat!(
            "SELECT rowid, CASE WHEN ",
            sqlite_login_prefix!(),
            " THEN CASE WHEN typeof(name)='text' AND typeof(data)='blob' THEN 1 ELSE -1 END ",
            "ELSE 0 END, CASE WHEN ",
            sqlite_login_prefix!(),
            " THEN CAST(name AS BLOB) END, CASE WHEN ",
            sqlite_login_prefix!(),
            " AND typeof(data)='blob' THEN data END FROM local_accounts NOT INDEXED ",
            $where,
            " ORDER BY rowid LIMIT 1"
        )
    };
}

#[derive(Clone, Copy)]
enum Encoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

impl Encoding {
    fn matches(self, key: &[u8], username: &str) -> bool {
        match self {
            Self::Utf8 => key.strip_prefix(b"login:") == Some(username.as_bytes()),
            Self::Utf16Le | Self::Utf16Be => {
                let (chunks, remainder) = key.as_chunks::<2>();
                if !remainder.is_empty() {
                    return false;
                }
                let units = chunks.iter().copied().map(|pair| match self {
                    Self::Utf16Le => u16::from_le_bytes(pair),
                    _ => u16::from_be_bytes(pair),
                });
                char::decode_utf16(units)
                    .map(|c| c.ok())
                    .eq("login:".chars().chain(username.chars()).map(Some))
            }
        }
    }
}

struct SqliteDirectory<'a, 'tx> {
    tx: &'a mut Transaction<'tx, Any>,
    encoding: Encoding,
}

impl SqliteDirectory<'_, '_> {
    fn decode_row(&self, row: &AnyRow) -> Result<Option<String>> {
        let kind: i64 = row.try_get(1).sql_context("Read SQLite login row kind")?;
        match kind {
            0 => Ok(None),
            1 => {
                let key: &[u8] = row.try_get(2).sql_context("Read SQLite login key")?;
                let data: &[u8] = row.try_get(3).sql_context("Read SQLite login data")?;
                decode(data, |username| self.encoding.matches(key, username)).map(Some)
            }
            _ => Err(AccountError::InvalidLocalState.into()),
        }
    }
}

impl Directory for SqliteDirectory<'_, '_> {
    type Position = i64;
    type Cursor = Option<i64>;

    async fn open(&mut self, after: Option<Self::Position>) -> Result<Self::Cursor> {
        Ok(after)
    }

    async fn next(
        &mut self,
        cursor: &mut Self::Cursor,
    ) -> Result<Option<(Self::Position, String)>> {
        loop {
            let query = match *cursor {
                Some(rowid) => sqlx::query(sqlite_select_row!("WHERE rowid > ?")).bind(rowid),
                // There is no sentinel rowid: even i64::MIN is a valid row.
                None => sqlx::query(sqlite_select_row!("")),
            };
            let Some(row) = fetch_row(self.tx, query).await? else {
                return Ok(None);
            };
            let rowid = row.try_get(0).sql_context("Read SQLite login rowid")?;
            *cursor = Some(rowid);
            if let Some(id) = self.decode_row(&row)? {
                return Ok(Some((rowid, id)));
            }
        }
    }

    async fn close(&mut self, _cursor: Self::Cursor) -> Result<()> {
        Ok(())
    }

    async fn replay(&mut self, at: Self::Position) -> Result<String> {
        let query = sqlx::query(sqlite_select_row!("WHERE rowid = ?")).bind(at);
        let row = fetch_row(self.tx, query)
            .await?
            .ok_or(AccountError::InvalidLocalState)?;
        self.decode_row(&row)?
            .ok_or_else(|| AccountError::InvalidLocalState.into())
    }
}

// SQLx Any cannot decode native tid. Store only fixed-size coordinates and
// interpolate only those integers in the ranged portal declaration.
#[derive(Clone, Copy)]
struct Tid(u32, u16);

impl Tid {
    fn parse(raw: &str) -> Option<Self> {
        let (block, offset) = raw.strip_prefix('(')?.strip_suffix(')')?.split_once(',')?;
        Some(Self(block.parse().ok()?, offset.parse().ok()?))
    }

    fn sql_text(self) -> String {
        format!("({},{})", self.0, self.1)
    }
}

#[derive(Clone, Copy)]
enum Portal {
    Outer,
    Inner,
}

struct PostgresDirectory<'a, 'tx> {
    tx: &'a mut Transaction<'tx, Any>,
}

impl PostgresDirectory<'_, '_> {
    fn decode_row(row: &AnyRow) -> Result<(Tid, String)> {
        let tid = Tid::parse(row.try_get(0).sql_context("Read PostgreSQL login TID")?)
            .ok_or(AccountError::InvalidLocalState)?;
        let key: &str = row.try_get(1).sql_context("Read PostgreSQL login key")?;
        let data: &[u8] = row.try_get(2).sql_context("Read PostgreSQL login data")?;
        let id = decode(data, |username| {
            key.strip_prefix("login:") == Some(username)
        })?;
        Ok((tid, id))
    }
}

impl Directory for PostgresDirectory<'_, '_> {
    type Position = Tid;
    type Cursor = Portal;

    async fn open(&mut self, after: Option<Self::Position>) -> Result<Self::Cursor> {
        const SELECT: &str = "SELECT ctid::text, name, data FROM local_accounts WHERE left(name,6) COLLATE \"C\" = 'login:'";
        let (portal, sql) = match after {
            None => (
                Portal::Outer,
                format!("DECLARE outer_scan NO SCROLL CURSOR FOR {SELECT}"),
            ),
            // This range partitions pairs by TID without requiring delivery order.
            Some(tid) => (
                Portal::Inner,
                format!(
                    "DECLARE inner_scan NO SCROLL CURSOR FOR {SELECT} AND ctid > '{}'::tid",
                    tid.sql_text()
                ),
            ),
        };
        sqlx::query(sqlx::AssertSqlSafe(sql))
            // Ranged declarations vary by position; don't accumulate plans.
            .persistent(false)
            .execute(&mut **self.tx)
            .await
            .sql_context("Open PostgreSQL login directory cursor")?;
        Ok(portal)
    }

    async fn next(
        &mut self,
        cursor: &mut Self::Cursor,
    ) -> Result<Option<(Self::Position, String)>> {
        let sql = match cursor {
            Portal::Outer => "FETCH FORWARD 1 FROM outer_scan",
            Portal::Inner => "FETCH FORWARD 1 FROM inner_scan",
        };
        fetch_row(self.tx, sqlx::query(sql))
            .await?
            .as_ref()
            .map(Self::decode_row)
            .transpose()
    }

    async fn close(&mut self, cursor: Self::Cursor) -> Result<()> {
        let sql = match cursor {
            Portal::Outer => "CLOSE outer_scan",
            Portal::Inner => "CLOSE inner_scan",
        };
        sqlx::query(sql)
            .execute(&mut **self.tx)
            .await
            .sql_context("Close PostgreSQL login directory cursor")?;
        Ok(())
    }

    async fn replay(&mut self, at: Self::Position) -> Result<String> {
        let query = sqlx::query(
            "SELECT ctid::text, name, data FROM local_accounts WHERE ctid = $1::text::tid",
        )
        .bind(at.sql_text());
        let row = fetch_row(self.tx, query)
            .await?
            .ok_or(AccountError::InvalidLocalState)?;
        let (_, id) = Self::decode_row(&row)?;
        Ok(id)
    }
}
