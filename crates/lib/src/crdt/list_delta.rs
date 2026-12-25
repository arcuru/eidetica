//! Standalone ordered operations on native lists.

use serde::{Deserialize, Deserializer, Serialize, de};

use super::{
    CRDT,
    doc::{List, Value},
};

/// A whole-list reset or a sequence of patches in merge order.
///
/// Patches stay separate until applied: native merges of nested values can
/// change meaning if regrouped (for example, a document, scalar, then document).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListDelta {
    /// Discard the preceding list and use this one verbatim.
    #[serde(rename = "Replace")]
    Replace(#[serde(deserialize_with = "decode_list")] List),
    /// Apply native list patches from first to last. An empty sequence is the identity.
    #[serde(rename = "Edit")]
    Edit(#[serde(deserialize_with = "decode_edits")] Vec<List>),
}

impl Default for ListDelta {
    fn default() -> Self {
        Self::Edit(Vec::new())
    }
}

impl ListDelta {
    /// Materialize against an empty list, retaining positions and tombstones.
    pub fn into_list(self) -> List {
        match self {
            Self::Replace(list) => list,
            Self::Edit(patches) => apply_patches(List::new(), &patches),
        }
    }
}

impl CRDT for ListDelta {
    fn merge(&self, other: &Self) -> crate::Result<Self> {
        Ok(match (self, other) {
            (_, Self::Replace(list)) => Self::Replace(list.clone()),
            (Self::Replace(list), Self::Edit(patches)) => {
                Self::Replace(apply_patches(list.clone(), patches))
            }
            (Self::Edit(left), Self::Edit(right)) => {
                Self::Edit(left.iter().chain(right).cloned().collect())
            }
        })
    }
}

fn apply_patches(mut list: List, patches: &[List]) -> List {
    for patch in patches {
        list.merge(patch);
    }
    list
}

// Restrict this Type without changing legacy List deserialization. Strict
// DAG-CBOR admission separately rejects duplicate and reordered positions.
fn decode_list<'de, D: Deserializer<'de>>(d: D) -> Result<List, D::Error> {
    let list = List::deserialize(d)?;
    check_positions::<D::Error>(&list)?;
    Ok(list)
}

fn decode_edits<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<List>, D::Error> {
    let edits = Vec::<List>::deserialize(d)?;
    edits.iter().try_for_each(check_positions::<D::Error>)?;
    Ok(edits)
}

fn check_positions<E: de::Error>(list: &List) -> Result<(), E> {
    if valid_list_positions(list) {
        Ok(())
    } else {
        Err(E::custom("list position denominator must be positive"))
    }
}

fn valid_list_positions(list: &List) -> bool {
    list.iter_with_positions()
        .all(|(position, value)| position.denominator > 0 && valid_value_positions(value))
}

fn valid_value_positions(value: &Value) -> bool {
    match value {
        Value::Doc(doc) => doc
            .iter_all()
            .all(|(_, value)| valid_value_positions(value)),
        Value::List(list) => valid_list_positions(list),
        _ => true,
    }
}
