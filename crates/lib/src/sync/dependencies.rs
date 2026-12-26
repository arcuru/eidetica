//! Local dependency settlement shared by immediate and periodic sync.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
};

use super::{MAX_DEPENDENCY_DEPTH, SyncError, peer_manager::PeerManager};
use crate::{Database, Instance, Result, database::VerifyReport, entry::ID};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Scope {
    tree: ID,
    snapshot: Option<crate::Snapshot>,
}

/// Acquire each immutable proof scope once. Independent scopes continue after
/// refusal or failure; parents retry only when local proof makes progress.
/// Raw client metadata is only a hint: the server proves every history bound.
pub(super) async fn acquire<F, Fut>(
    instance: &Instance,
    sync_tree: &Database,
    root: &ID,
    root_snapshot: Option<crate::Snapshot>,
    mut fetch: F,
) -> Result<()>
where
    F: FnMut(ID, Vec<ID>, Option<super::protocol::SyncBounds>) -> Fut,
    Fut: Future<Output = Result<VerifyReport>>,
{
    let root_scope = Scope {
        tree: root.clone(),
        snapshot: root_snapshot,
    };
    let mut paths = HashMap::from([(root_scope.clone(), (Vec::<ID>::new(), Vec::new()))]);
    let mut seen = HashSet::new();
    let mut pending = vec![root_scope.clone()];
    let mut queued = HashSet::from([root_scope]);
    let mut waiting: HashMap<ID, HashSet<Scope>> = HashMap::new();
    let mut reports: HashMap<ID, VerifyReport> = HashMap::new();
    let mut failures = Vec::new();

    while let Some(scope) = pending.pop() {
        queued.remove(&scope);
        let (path, path_snapshots) = paths[&scope].clone();
        if path.len() > MAX_DEPENDENCY_DEPTH {
            failures.push((
                scope.tree.clone(),
                SyncError::SyncProtocolError(format!(
                    "delegated database dependency depth exceeds {MAX_DEPENDENCY_DEPTH}"
                ))
                .into(),
            ));
            continue;
        }
        let first_fetch = seen.insert(scope.clone());
        let result = if first_fetch {
            let bounds = scope
                .snapshot
                .clone()
                .map(|snapshot| super::protocol::SyncBounds {
                    snapshot,
                    path_snapshots: path_snapshots.clone(),
                });
            match super::utils::require_network_path(instance, &scope.tree, &path).await {
                Ok(()) => fetch(scope.tree.clone(), path.clone(), bounds).await,
                Err(error) => Err(error),
            }
        } else {
            Database::open(instance, &scope.tree).await?.verify().await
        };
        let report = match result {
            Ok(report) => report,
            Err(error) => {
                // Retain the original error, including storage/operational
                // failures; never substitute an empty verification success.
                if path.is_empty() && reports.is_empty() {
                    return Err(error);
                }
                failures.push((scope.tree.clone(), error));
                seen.remove(&scope);
                continue;
            }
        };
        let snapshot = match &scope.snapshot {
            Some(snapshot) => snapshot.clone(),
            None => instance.backend().snapshot(&scope.tree).await?,
        };
        let mut discovered = if snapshot.is_empty() {
            Default::default()
        } else {
            super::history::required_snapshots(instance, &scope.tree, &snapshot).await?
        };
        // An incomplete genesis may have no settings yet. Keep its explicit
        // verifier dependencies as retry hints, without trusting its metadata.
        let required = &mut discovered.required;
        for dependency in &report.dependencies {
            if discovered
                .paths
                .iter()
                .flat_map(|(_, path)| path)
                .any(|step| step.tree == dependency.database_id)
            {
                continue;
            }
            required
                .entry(dependency.database_id.clone())
                .or_insert_with(|| {
                    vec![(
                        crate::Snapshot::from(dependency.missing.clone()),
                        snapshot.clone(),
                    )]
                });
        }
        if !required.is_empty() {
            let txn = sync_tree.new_transaction().await?;
            let peers = PeerManager::new(&txn);
            for dependency in &discovered.direct {
                // Do not install routing or fetch on refusal or read failure.
                if let Err(error) = super::utils::require_network_root(instance, dependency).await {
                    required.remove(dependency);
                    failures.push((dependency.clone(), error));
                    continue;
                }
                peers.add_dependency(&scope.tree, dependency).await?;
            }
            for dependency in required.keys() {
                waiting
                    .entry(dependency.clone())
                    .or_default()
                    .insert(scope.clone());
            }
            txn.commit().await?;
        }
        let mut scopes = Vec::new();
        for (tree, snapshots) in discovered.required.into_iter().rev() {
            for (selected, witness) in snapshots.into_iter().rev() {
                scopes.push((
                    tree.clone(),
                    selected,
                    Vec::<crate::auth::DelegationStep>::new(),
                    witness,
                ));
            }
        }
        // Nested signed claims carry the actual direct path. Do not invent
        // root→leaf edges or bypass an intermediate node's serving policy.
        for (witness, claim) in discovered.paths {
            for (index, step) in claim.iter().enumerate().skip(1) {
                scopes.push((
                    step.tree.clone(),
                    step.tips.clone().into(),
                    claim[..index].to_vec(),
                    witness.clone(),
                ));
            }
        }
        for (tree, selected, prefix, witness) in scopes {
            let child = Scope {
                tree: tree.clone(),
                snapshot: Some(selected),
            };
            if !seen.contains(&child) && queued.insert(child.clone()) {
                let mut child_path = path.clone();
                child_path.push(scope.tree.clone());
                child_path.extend(prefix.iter().map(|step| step.tree.clone()));
                let mut child_snapshots = path_snapshots.clone();
                // A full replica may include invalid/unsettled siblings.
                // Request proof through the actual referencing ancestor, not
                // a raw frontier the server cannot legitimately authorize.
                // Explicit historical pulls already have a Verified server
                // bound, and must retain that caller-selected entitlement.
                child_snapshots.push(if path.is_empty() && scope.snapshot.is_none() {
                    witness
                } else {
                    snapshot.clone()
                });
                child_snapshots.extend(prefix.iter().map(|step| step.tips.clone().into()));
                if tree == *root
                    && paths
                        .keys()
                        .any(|s| s.tree == *root && s.snapshot.is_none())
                {
                    seen.insert(child.clone());
                }
                paths.insert(child.clone(), (child_path, child_snapshots));
                pending.push(child);
            }
        }
        let progress = first_fetch || report.verified > 0 || report.failed > 0;
        let latest = reports.entry(scope.tree.clone()).or_default();
        latest.verified += report.verified;
        latest.failed += report.failed;
        latest.still_unverified = report.still_unverified;
        latest.dependencies = report.dependencies;
        if progress && let Some(parents) = waiting.get(&scope.tree) {
            for parent in parents {
                if queued.insert(parent.clone()) {
                    pending.push(parent.clone());
                }
            }
        }
    }
    let mut reports: Vec<_> = reports.into_iter().collect();
    reports.sort_by(|a, b| a.0.cmp(&b.0));
    if failures.is_empty()
        && reports
            .iter()
            .all(|(_, r)| r.failed == 0 && r.still_unverified == 0)
    {
        Ok(())
    } else {
        Err(SyncError::PartialSync { reports, failures }.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NewAccount, auth::crypto::PrivateKey, backend::database::InMemory, crdt::Doc,
        database::VerificationDependency, sync::Sync,
    };

    async fn graph(size: usize) -> Result<(Instance, Sync, Vec<ID>)> {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        let sync = Sync::new(instance.clone()).await?;
        let mut roots = Vec::new();
        for _ in 0..size {
            roots.push(
                Database::create(&instance, PrivateKey::generate(), Doc::new())
                    .await?
                    .root_id()
                    .clone(),
            );
        }
        Ok((instance, sync, roots))
    }

    fn blocked(roots: Vec<ID>) -> VerifyReport {
        VerifyReport {
            still_unverified: 1,
            dependencies: roots
                .into_iter()
                .map(|database_id| VerificationDependency {
                    missing: vec![database_id.clone()],
                    database_id,
                })
                .collect(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn shared_cycle_fetches_each_replica_once() -> Result<()> {
        let (instance, sync, roots) = graph(4).await?;
        let mut fetched = Vec::new();
        let error = acquire(&instance, &sync.sync_tree, &roots[0], None, |tree, _, _| {
            fetched.push(tree.clone());
            let children = if tree == roots[0] {
                vec![roots[1].clone(), roots[2].clone()]
            } else if tree == roots[3] {
                vec![roots[0].clone()]
            } else {
                vec![roots[3].clone()]
            };
            std::future::ready(Ok(blocked(children)))
        })
        .await
        .unwrap_err();
        assert!(
            matches!(error, crate::Error::Sync(ref e) if matches!(**e, SyncError::PartialSync { .. }))
        );
        fetched.sort();
        let mut expected = roots;
        expected.sort();
        assert_eq!(
            fetched, expected,
            "shared/cyclic edges must not duplicate network acquisition"
        );
        Ok(())
    }

    #[tokio::test]
    async fn depth_bound_precedes_the_next_fetch() -> Result<()> {
        let (instance, sync, roots) = graph(MAX_DEPENDENCY_DEPTH + 2).await?;
        let mut fetched = 0;
        let error = acquire(
            &instance,
            &sync.sync_tree,
            &roots[0],
            None,
            |tree, path, _| {
                fetched += 1;
                assert_eq!(tree, roots[path.len()]);
                std::future::ready(Ok(blocked(vec![roots[path.len() + 1].clone()])))
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(error, crate::Error::Sync(e)
            if matches!(*e, SyncError::PartialSync { ref failures, .. }
                if failures.iter().any(|(_, e)| matches!(e, crate::Error::Sync(e)
                    if matches!(**e, SyncError::SyncProtocolError(ref reason) if reason.contains("depth exceeds")))))));
        assert_eq!(fetched, MAX_DEPENDENCY_DEPTH + 1);
        Ok(())
    }

    #[tokio::test]
    async fn incomplete_genesis_stays_retryable_without_unverified_settings() -> Result<()> {
        use crate::backend::VerificationStatus;
        let (instance, sync, _) = graph(0).await?;
        let root = crate::Entry::root_builder()
            .set_subtree_data("data", b"{}")
            .build()?;
        let id = root.id();
        instance.backend().put(root).await?;
        acquire(&instance, &sync.sync_tree, &id, None, |tree, _, _| {
            let instance = &instance;
            async move { Database::open(instance, &tree).await?.verify().await }
        })
        .await
        .unwrap_err();
        assert_eq!(
            instance
                .require_local_engine()?
                .get_verification_status(&id)
                .await?,
            VerificationStatus::Unverified
        );
        assert!(
            Database::open(&instance, &id)
                .await?
                .snapshot()
                .await?
                .is_empty()
        );
        assert!(sync.database_dependencies(&id).await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn acquisition_preserves_operational_errors() -> Result<()> {
        let (instance, sync, roots) = graph(1).await?;
        let error = acquire(&instance, &sync.sync_tree, &roots[0], None, |_, _, _| {
            std::future::ready(Err(
                SyncError::Network("acquisition unavailable".into()).into()
            ))
        })
        .await
        .unwrap_err();
        assert!(matches!(error, crate::Error::Sync(e)
            if matches!(*e, SyncError::Network(ref reason) if reason == "acquisition unavailable")));
        Ok(())
    }

    #[tokio::test]
    async fn denied_dependency_does_not_stop_independent_fetches() -> Result<()> {
        let (instance, sync, roots) = graph(3).await?;
        let local = crate::sync::verified_tests::marked_database(&instance).await?;
        let mut fetched = Vec::new();
        let result = acquire(&instance, &sync.sync_tree, &roots[0], None, |tree, _, _| {
            fetched.push(tree.clone());
            std::future::ready(if tree == roots[0] {
                Ok(blocked(vec![
                    roots[1].clone(),
                    roots[2].clone(),
                    local.root_id().clone(),
                ]))
            } else if tree == roots[1] {
                Err(SyncError::PermissionDenied("child denied".into()).into())
            } else {
                Ok(VerifyReport::default())
            })
        })
        .await;
        assert!(
            result.is_err(),
            "an unresolved denial must not be reported as complete"
        );
        assert!(
            !fetched.contains(local.root_id()),
            "local proof must never be requested"
        );
        assert!(
            fetched.contains(&roots[2]),
            "independent child must be fetched despite the earlier denial"
        );
        Ok(())
    }

    #[tokio::test]
    async fn child_operational_failure_is_preserved_while_independent_work_continues() -> Result<()>
    {
        let (instance, sync, roots) = graph(3).await?;
        let mut independent_fetched = false;
        let error = acquire(&instance, &sync.sync_tree, &roots[0], None, |tree, _, _| {
            if tree == roots[2] {
                independent_fetched = true;
            }
            std::future::ready(if tree == roots[0] {
                Ok(blocked(vec![roots[1].clone(), roots[2].clone()]))
            } else if tree == roots[1] {
                Err(crate::backend::BackendError::FileIo {
                    source: std::io::Error::other("injected storage outage"),
                }
                .into())
            } else {
                Ok(VerifyReport::default())
            })
        })
        .await
        .unwrap_err();
        let crate::Error::Sync(error) = error else {
            panic!("expected partial result");
        };
        let SyncError::PartialSync { failures, .. } = *error else {
            panic!("expected partial result");
        };
        assert!(independent_fetched);
        assert!(failures.iter().any(|(tree, error)| *tree == roots[1] && matches!(error,
            crate::Error::Backend(e) if matches!(**e, crate::backend::BackendError::FileIo { ref source }
                if source.to_string() == "injected storage outage"))));
        Ok(())
    }
}
