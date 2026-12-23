use crate::state::{ReadContext, ReadScope};

use super::{DatabaseKey, Plan, ReadClient, ReadError, Source, local_limit, wire};
use crate::service::read_v1::{
    TableBudget,
    table_body::{Completion, Decoder, Disposition, Mode},
};

/// An exclusive position scoped to the signer and exact Table selection.
/// It is neither authorization nor proof that the caller applied the prefix.
/// This type has no persistence or wire compatibility contract.
#[derive(Clone)]
pub struct TablePosition(Box<wire::TablePosition>);

impl std::fmt::Debug for TablePosition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TablePosition").finish_non_exhaustive()
    }
}

/// A live row (cold page) or a net change (delta page) in projected key order.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TableRow {
    pub key: String,
    /// Present JSON at the base, if any. Always absent in a cold page.
    pub old_json: Option<Vec<u8>>,
    /// Present JSON at the target, if any. `Some(b"null".to_vec())` is not absence.
    pub new_json: Option<Vec<u8>>,
}

/// Whether this request proved exhaustion of the selected suffix.
#[derive(Debug)]
pub enum TableDisposition {
    Exhausted,
    More(TablePosition),
}

/// One validated page, returned only after Complete and clean trailers.
/// Exhausting a resumed suffix does not prove coverage of its skipped prefix.
#[derive(Debug)]
#[non_exhaustive]
pub struct TablePage {
    pub source: Source,
    pub base: Option<ReadContext>,
    pub store: String,
    pub rows: Vec<TableRow>,
    /// Encoded body bytes, excluding control and transport framing.
    pub body_bytes: usize,
    pub disposition: TableDisposition,
}

impl ReadClient {
    /// Read a bounded Table suffix at an exact Verified cut. Supply `base` for
    /// net changes from another exact Verified cut of the same database.
    /// A continuation must use the same signer and selection; budgets may
    /// change. A fresh RPC authorizes each call, including resumed reads.
    /// No result or position is returned on failure. Applications decide if
    /// they trust provenance across reconnects and when to publish a cut.
    pub async fn read_table(
        &self,
        key: &DatabaseKey,
        target: &ReadContext,
        store: &str,
        base: Option<&ReadContext>,
        budget: TableBudget,
        position: Option<&TablePosition>,
    ) -> Result<TablePage, ReadError> {
        let limits = self.table.ok_or(ReadError::Unsupported)?;
        if target.scope() != ReadScope::Verified
            || base.is_some_and(|base| {
                base.scope() != ReadScope::Verified || base.database() != target.database()
            })
        {
            return Err(ReadError::Unsupported);
        }
        budget.check(limits.object).map_err(local_limit)?;
        if target.snapshot().len() > wire::MAX_TIPS
            || base.is_some_and(|base| base.snapshot().len() > wire::MAX_TIPS)
        {
            return Err(ReadError::LocalLimit);
        }
        let selection = wire::TableCut {
            store: store.to_owned(),
            target: target.snapshot().clone(),
            base: base.map(|at| at.snapshot().clone()),
        };
        let query = Self::query(
            key,
            target.database(),
            wire::query::Operation::Table(Box::new(wire::TableQuery {
                selection: Some(selection.wire_selection()),
                max_rows: budget.rows as u32,
                max_body_bytes: budget.bytes as u32,
                resume: position.map(|position| position.0.as_ref().clone()),
            })),
        )?;
        let plan =
            Plan::parse_with_object_cap(query.clone(), limits.object).map_err(local_limit)?;
        let wire::Operation::Table(table) = &plan.operation else {
            unreachable!("parsed a Table query")
        };
        let mut decoder = Decoder::new(
            if table.selection.base.is_some() {
                Mode::Delta
            } else {
                Mode::Page
            },
            table.budget,
            table.after.as_deref(),
            limits.object,
            limits.chunk,
        )
        .map_err(local_limit)?;
        let mut started = self.start(key, query, &plan).await?;
        let end = started.collect(|chunk| decoder.push(&chunk)).await?;
        let meta = end
            .table
            .ok_or(ReadError::InvalidData("missing Table completion"))?;
        use wire::table_completion::Disposition as WireDisposition;
        let completion = Completion {
            rows: meta.row_count as usize,
            bytes: meta.body_bytes as usize,
            disposition: match meta.disposition {
                Some(WireDisposition::Exhausted(true)) => Disposition::Exhausted,
                Some(WireDisposition::More(key)) => Disposition::More(key),
                _ => return Err(ReadError::InvalidData("invalid Table disposition")),
            },
        };
        let rows = decoder.finish(&completion).map_err(|err| match err {
            ReadError::Limit => ReadError::InvalidData("oversized Table key"),
            err => err,
        })?;
        let rows = rows
            .into_iter()
            .map(|row| {
                let key = row
                    .key
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .ok_or(ReadError::InvalidData("invalid Table key"))?;
                Ok(TableRow {
                    key,
                    old_json: row.old_json,
                    new_json: row.new_json,
                })
            })
            .collect::<Result<_, ReadError>>()?;
        let disposition = match completion.disposition {
            Disposition::Exhausted => TableDisposition::Exhausted,
            Disposition::More(key) => TableDisposition::More(TablePosition(Box::new(
                plan.table_position(&table.selection, key)?,
            ))),
        };
        Ok(TablePage {
            source: started.source,
            base: table.selection.base.as_ref().map(|base| plan.context(base)),
            store: table.selection.store.clone(),
            rows,
            body_bytes: completion.bytes,
            disposition,
        })
    }
}
