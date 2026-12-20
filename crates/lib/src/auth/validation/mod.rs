//! Authentication validation for Eidetica
//!
//! This module provides validation logic for authentication information,
//! including key resolution, permission checking, and signature verification.

pub mod delegation;
pub mod entry;
pub(crate) mod floors;
pub(crate) mod indexed;
pub mod permissions;
pub mod resolver;

#[cfg(test)]
mod tests;

// Re-export the main validator
pub use entry::AuthValidator;

/// Native validation has no service limits. Point reads share one absolute
/// deadline across live authority, historical replay and signature checks.
#[derive(Clone, Copy, Default)]
pub(crate) struct ValidationWork {
    #[cfg(all(unix, feature = "service-read-v1"))]
    deadline: Option<tokio::time::Instant>,
}

impl ValidationWork {
    pub(crate) fn checkpoint(self) -> crate::Result<()> {
        #[cfg(all(unix, feature = "service-read-v1"))]
        if self
            .deadline
            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            return Err(crate::state::StateError::Limit.into());
        }
        Ok(())
    }

    pub(crate) fn settings(self, _entry: &crate::Entry) -> crate::Result<()> {
        self.checkpoint()?;
        // SQL merge paths compare signed heights. Refuse unsupported evidence
        // on every backend, even for dependency and historical folds.
        #[cfg(all(unix, feature = "service-read-v1"))]
        if self.deadline.is_some()
            && _entry.in_subtree(crate::constants::SETTINGS)
            && _entry.subtree_height(crate::constants::SETTINGS)? > i64::MAX as u64
        {
            return Err(crate::state::StateError::Refused.into());
        }
        Ok(())
    }

    pub(crate) fn candidates(self, _count: usize) -> crate::Result<()> {
        self.checkpoint()?;
        #[cfg(all(unix, feature = "service-read-v1"))]
        if self.deadline.is_some() && _count > 64 {
            return Err(crate::state::StateError::Limit.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod floor_tests;
