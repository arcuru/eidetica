use super::{StructuredStore, schema::StructuredType};
use crate::{
    Result,
    crdt::{Doc, ListDelta, doc::List},
};

/// One native list with ordered replacement and positional edits.
///
/// Use a new Store name. This Type does not read or change `docstore:v0`
/// values, including lists nested inside a Doc.
pub type ListStore = StructuredStore<ListDelta>;

impl StructuredType for ListDelta {
    const TYPE_ID: &'static str = "liststore:v0.1";
    type Data = Self;

    fn grammar(_: &[Doc]) -> Result<Doc> {
        Ok(Doc::new()) // Neither the wire representation nor merge uses config.
    }
}

impl StructuredStore<ListDelta> {
    /// Replace the complete list, including its positions and tombstones.
    /// An empty list clears it. Concurrent edits ordered after this operation
    /// still apply, even if their positions came from the previous list.
    pub async fn replace(&self, list: List) -> Result<()> {
        self.apply(ListDelta::Replace(list)).await
    }

    /// Merge only the supplied positions. Omitted positions are unchanged.
    /// Supply a tombstone at an existing position to remove that element.
    pub async fn edit(&self, patch: List) -> Result<()> {
        self.apply(ListDelta::Edit(vec![patch])).await
    }

    /// Read history and staged changes. No contribution is `None`; clearing
    /// the list yields `Some(List::new())`.
    pub async fn list(&self) -> Result<Option<List>> {
        let state = self.read().await?;
        Ok(state.has_source().then(|| state.into_value().into_list()))
    }
}
