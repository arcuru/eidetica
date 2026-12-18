//! Permission system for authentication
//!
//! This module defines the permission levels and operations for authentication.

use serde::{Deserialize, Serialize};

use super::super::permission::clamp_permission;
use crate::crdt::{CRDTError, Doc, doc::Value};

/// Permission levels for authenticated operations
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Permission {
    /// Full administrative access including settings and key management
    /// Lower numbers are stronger within Admin. Admin is stronger than Write.
    /// Grant edits compare effective authority; priority is not a merge rule.
    Admin(u32),
    /// Read and write access to data (excludes settings modifications)
    /// Lower numbers are stronger within Write. Write cannot edit grants.
    Write(u32),
    /// Read-only access to data
    Read,
}

impl PartialOrd for Permission {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Permission {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.ordering_value().cmp(&other.ordering_value())
    }
}

impl Permission {
    /// Calculate ordering value for mathematical comparison
    /// Read = 0, Write(p) = 1 + u32::MAX - p, Admin(p) = 2 + (2 * u32::MAX) - p
    /// This ensures Admin permissions are always > Write permissions
    fn ordering_value(&self) -> u64 {
        match self {
            Permission::Read => 0,
            Permission::Write(p) => 1 + (u32::MAX as u64) - (*p as u64),
            Permission::Admin(p) => 2 + (2 * u32::MAX as u64) - (*p as u64),
        }
    }

    /// Get the priority level for permissions that have one
    pub fn priority(&self) -> Option<u32> {
        match self {
            Permission::Read => None,
            Permission::Write(priority) => Some(*priority),
            Permission::Admin(priority) => Some(*priority),
        }
    }

    /// Check if this permission allows writing data
    pub fn can_write(&self) -> bool {
        matches!(self, Permission::Write(_) | Permission::Admin(_))
    }

    /// Check if this permission allows administrative operations
    pub fn can_admin(&self) -> bool {
        matches!(self, Permission::Admin(_))
    }

    /// Clamp permissions to a maximum level
    ///
    /// Used for delegated tree delegation to ensure users cannot escalate
    /// their permissions beyond what was granted in the main tree.
    /// Returns the minimum of self and max_permission.
    pub fn clamp_to(&self, max_permission: &Permission) -> Permission {
        use std::cmp::min;
        min(*self, *max_permission)
    }

    /// Clamp permissions within bounds (for delegated trees)
    ///
    /// Applies both minimum and maximum bounds from PermissionBounds.
    /// If min is specified and self is below min, raises to min.
    /// If self is above max, lowers to max.
    pub fn clamp_to_bounds(&self, bounds: &PermissionBounds) -> Permission {
        clamp_permission(*self, bounds)
    }
}

/// Status of an authentication key
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum KeyStatus {
    /// Key is active and can create new entries
    Active,
    /// This grant no longer authorizes entries that observe the revocation.
    /// Historical entries are preserved; other grants and the global floor still apply.
    Revoked,
}

/// Permission bounds for delegated trees
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermissionBounds {
    /// Maximum permission level (required)
    pub max: Permission,
    /// Minimum permission level (optional)
    pub min: Option<Permission>,
}

impl Default for PermissionBounds {
    fn default() -> Self {
        Self {
            max: Permission::Read,
            min: None,
        }
    }
}

// ==================== Doc Conversions ====================

impl From<Permission> for Value {
    fn from(perm: Permission) -> Value {
        Value::Doc(Doc::from(perm))
    }
}

impl From<Permission> for Doc {
    fn from(perm: Permission) -> Doc {
        let mut doc = Doc::new();
        match perm {
            Permission::Admin(p) => {
                doc.set("type", "Admin");
                doc.set("priority", p);
            }
            Permission::Write(p) => {
                doc.set("type", "Write");
                doc.set("priority", p);
            }
            Permission::Read => {
                doc.set("type", "Read");
            }
        }
        doc
    }
}

impl TryFrom<&Doc> for Permission {
    type Error = crate::Error;

    fn try_from(doc: &Doc) -> crate::Result<Self> {
        let ptype = doc
            .get_as::<&str>("type")
            .ok_or_else(|| CRDTError::ElementNotFound {
                key: "type".to_string(),
            })?;
        match ptype {
            "Admin" => {
                let p =
                    doc.get_as::<i64>("priority")
                        .ok_or_else(|| CRDTError::ElementNotFound {
                            key: "priority".to_string(),
                        })?;
                Ok(Permission::Admin(p as u32))
            }
            "Write" => {
                let p =
                    doc.get_as::<i64>("priority")
                        .ok_or_else(|| CRDTError::ElementNotFound {
                            key: "priority".to_string(),
                        })?;
                Ok(Permission::Write(p as u32))
            }
            "Read" => Ok(Permission::Read),
            other => Err(CRDTError::DeserializationFailed {
                reason: format!("unknown Permission type: {other}"),
            }
            .into()),
        }
    }
}

impl From<PermissionBounds> for Value {
    fn from(bounds: PermissionBounds) -> Value {
        Value::Doc(Doc::from(bounds))
    }
}

impl From<PermissionBounds> for Doc {
    fn from(bounds: PermissionBounds) -> Doc {
        let mut doc = Doc::new();
        doc.set("max", bounds.max);
        if let Some(min) = bounds.min {
            doc.set("min", min);
        }
        doc
    }
}

impl TryFrom<&Doc> for PermissionBounds {
    type Error = crate::Error;

    fn try_from(doc: &Doc) -> crate::Result<Self> {
        let max_doc = match doc.get("max") {
            Some(Value::Doc(d)) => d,
            _ => {
                return Err(CRDTError::ElementNotFound {
                    key: "max".to_string(),
                }
                .into());
            }
        };
        let max = Permission::try_from(max_doc)?;

        let min = match doc.get("min") {
            Some(Value::Doc(d)) => Some(Permission::try_from(d)?),
            _ => None,
        };

        Ok(PermissionBounds { max, min })
    }
}

/// Operation types for permission checking
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// Writing data to non-settings subtrees
    WriteData,
    /// Writing to _settings subtree (includes authentication modifications)
    WriteSettings,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_permission_doc_priority_range() {
        for (kind, with_priority) in [
            ("Admin", Permission::Admin as fn(u32) -> Permission),
            ("Write", Permission::Write),
        ] {
            let mut doc = Doc::new();
            doc.set("type", kind);
            for priority in [0, u32::MAX] {
                doc.set("priority", i64::from(priority));
                let expected = with_priority(priority);
                assert_eq!(Permission::try_from(&doc).unwrap(), expected);
                assert_eq!(
                    Doc::from(expected).get_as::<i64>("priority"),
                    Some(i64::from(priority))
                );
            }
            for priority in [-1, i64::from(u32::MAX) + 1] {
                doc.set("priority", priority);
                assert!(Permission::try_from(&doc).is_err(), "{kind}({priority})");
            }
        }
    }
}
