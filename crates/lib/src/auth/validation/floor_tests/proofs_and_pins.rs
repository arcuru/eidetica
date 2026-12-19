//! Verified-history proofs, retry/cache recovery and authenticated settings pins.

use super::super::{delegation::DelegationResolver, floors::DerivedFloors};
use super::*;

/// A remote entry cannot drop an authenticated parent's pin by omitting
/// metadata, even if it does not modify `_settings` itself.
#[tokio::test]
async fn empty_pin_cannot_promote_unsigned_child() {
    let fx = fixture().await;
    let parents = fx.tips().await;
    let entry = Entry::builder(fx.target.root_id().clone())
        .set_height(fx.height_after(&parents).await)
        .set_parents(parents)
        .set_subtree_data("data", b"unsigned")
        .build()
        .unwrap();
    assert_eq!(fx.submit_remote(entry).await, VerificationStatus::Failed);
}

/// An actually unconfigured tree still permits unsigned entries with no pin.
#[tokio::test]
async fn empty_pin_allows_unsigned_child_without_settings() {
    let instance = new_instance().await;
    let backend = instance.require_local_engine().unwrap();
    let root = Entry::root_builder().build().unwrap();
    let root_id = root.id();
    backend.put(root).await.unwrap();
    backend
        .update_verification_status(&root_id, VerificationStatus::Verified)
        .await
        .unwrap();
    let child = Entry::builder(root_id.clone())
        .add_parent(root_id.clone())
        .set_height(1)
        .build()
        .unwrap();
    let child_id = child.id();
    instance
        .put_remote_entries(&root_id, vec![child])
        .await
        .unwrap();
    assert_eq!(
        backend.get_verification_status(&child_id).await.unwrap(),
        VerificationStatus::Verified
    );
}

/// A Verified foreign main parent cannot provide a shortcut around the
/// target tree's authenticated history.
#[tokio::test]
async fn foreign_main_parent_cannot_promote_unsigned_child() {
    let fx = fixture().await;
    let parents = [fx.tips().await, fx.i0.clone()].concat();
    let entry = Entry::builder(fx.target.root_id().clone())
        .set_height(fx.height_after(&parents).await)
        .set_parents(parents)
        .set_subtree_data("data", b"unsigned foreign-parent")
        .build()
        .unwrap();
    assert_eq!(fx.submit_remote(entry).await, VerificationStatus::Failed);
}

/// An empty configured pointer on the second hop cannot authorize a claim,
/// even though the claim itself names a complete, verified identity snapshot.
#[tokio::test]
async fn nested_empty_configured_pointer_is_invalid() {
    let fx = fixture().await;
    let m = Database::create(&fx.instance, PrivateKey::generate(), Doc::new())
        .await
        .unwrap();
    let mut doc = Doc::new();
    doc.set(
        format!("auth.delegations.{}", fx.identity.root_id()),
        delegation_ref(fx.identity.root_id(), vec![]),
    );
    let parent = m.snapshot().await.unwrap().into_tips();
    let settings_parents = fx
        .engine()
        .store_snapshot_at(
            m.root_id(),
            SETTINGS,
            &crate::Snapshot::from(parent.clone()),
        )
        .await
        .unwrap()
        .into_tips();
    // Simulate an older, already-Verified middle tree whose signed settings
    // contain an empty pointer. This tests resolution rather than validating
    // the middle tree's own new pointer write.
    let entry = Entry::builder(m.root_id().clone())
        .set_parents(parent)
        .set_subtree_parents(SETTINGS, settings_parents)
        .set_subtree_data(SETTINGS, serde_json::to_vec(&doc).unwrap())
        .set_height(10)
        .build()
        .unwrap();
    let middle = entry.id();
    fx.engine().put(entry).await.unwrap();
    fx.engine()
        .update_verification_status(&middle, VerificationStatus::Verified)
        .await
        .unwrap();
    let admin = Database::open(&fx.instance, fx.target.root_id())
        .await
        .unwrap()
        .with_key(crate::database::DatabaseKey::new(fx.target_admin.clone()));
    let txn = admin.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .add_delegated_tree(delegation_ref(m.root_id(), vec![middle.clone()]))
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let attempt = fx
        .delegated(
            &fx.tips().await,
            &[(m.root_id(), &[middle]), (fx.identity.root_id(), &fx.i0)],
            &fx.member,
        )
        .await;
    let (_, auth) = fx.pinned_settings().await;
    let mut resolver = DelegationResolver::new();
    let SigKey::Delegation { path, hint } = &attempt.auth().key else {
        panic!("expected delegation")
    };
    let result = resolver
        .resolve_delegation_path(path, hint, &auth, &fx.instance)
        .await;
    assert!(matches!(result, Err(Error::Auth(e))
        if matches!(&*e, AuthError::InvalidDelegationTips { claimed_tips, .. } if claimed_tips.is_empty())));
    fx.reject(&attempt, "empty nested pointer cannot authorize a claim")
        .await;
}

/// The floor cannot be established from partial history: an ancestor missing
/// locally surfaces as the retriable `DelegatedTreeUnsynced`, never as a
/// verdict either way.
#[tokio::test]
async fn floor_with_missing_ancestor_is_retriable_not_a_verdict() {
    let fx = fixture().await;
    let a = fx.via_identity(&fx.tips().await, &fx.i1).await;
    // Deliberately *not* stored: a's ID is a dangling parent.
    let c = fx.via_identity(&[a.id()], &fx.i0).await;
    let err = fx
        .validate(&c)
        .await
        .expect_err("missing ancestor must not produce a verdict");
    match err {
        Error::Auth(e) => match *e {
            AuthError::DelegatedTreeUnsynced { tree_id, missing } => {
                assert_eq!(&tree_id, fx.target.root_id());
                assert_eq!(missing, vec![a.id()]);
            }
            other => panic!("expected DelegatedTreeUnsynced, got {other:?}"),
        },
        other => panic!("expected Auth error, got {other:?}"),
    }
}

/// Signed settings edges must represent the main-parent causal frontier.
/// The resulting floor must not be inferred by folding main ancestry when
/// the actual settings store would see a different DAG.
#[tokio::test]
async fn settings_parent_frontier_omission_and_extraneous_edge_fail_remote() {
    let fx = fixture().await;
    let base = fx.tips().await;
    let write = settings_entry(&fx, pointer_write(fx.identity.root_id(), fx.i1.clone())).await;
    let raw = write.data(SETTINGS).unwrap().clone();
    let metadata = write.metadata().unwrap().to_vec();
    let height = write.height();
    let make = |parents: Vec<ID>, subtree_parents: Vec<ID>| {
        let e = Entry::builder(fx.target.root_id().clone())
            .set_parents(parents)
            .set_subtree_data(SETTINGS, raw.clone())
            .set_subtree_parents(SETTINGS, subtree_parents)
            .set_metadata(metadata.clone())
            .set_height(height + 1)
            .build()
            .unwrap();
        Fixture::sign(
            e,
            SigKey::from_pubkey(&fx.target_admin.public_key()),
            &fx.target_admin,
        )
    };
    let omitted = make(base.clone(), vec![]);
    assert_eq!(
        fx.submit_remote(omitted.clone()).await,
        VerificationStatus::Failed
    );
    assert!(
        !fx.target
            .snapshot()
            .await
            .unwrap()
            .tips()
            .contains(&omitted.id())
    );

    // A concurrent settings write exists locally but is not a main ancestor
    // of the entry whose settings parents forge a link to it.
    let sibling = settings_entry(&fx, Doc::new()).await;
    let sibling = fx.accept(&sibling, "valid settings sibling").await;
    let extraneous = make(base, vec![sibling]);
    assert_eq!(
        fx.submit_remote(extraneous.clone()).await,
        VerificationStatus::Failed
    );
    assert!(
        !fx.target
            .snapshot()
            .await
            .unwrap()
            .tips()
            .contains(&extraneous.id())
    );
}

/// A present but not locally Verified dependency is not a proof, even when
/// all of its bytes and its main-tree ancestry are already held locally.
#[tokio::test]
async fn delegated_present_unverified_tip_is_retryable() {
    let fx = fixture().await;
    let tip = &fx.i1[0];
    fx.engine()
        .update_verification_status(tip, VerificationStatus::Unverified)
        .await
        .unwrap();
    let entry = fx.via_identity(&fx.tips().await, &fx.i1).await;
    assert!(
        matches!(fx.validate(&entry).await, Err(Error::Auth(e)) if e.is_delegated_tree_unsynced())
    );
    let pointer = settings_entry(&fx, pointer_write(fx.identity.root_id(), fx.i1.clone())).await;
    assert!(
        matches!(fx.validate(&pointer).await, Err(Error::Auth(e)) if e.is_delegated_tree_unsynced())
    );
    fx.engine()
        .update_verification_status(tip, VerificationStatus::Verified)
        .await
        .unwrap();
    fx.accept(&entry, "explicit retry after verifying dependency")
        .await;
}

/// A current-tip cache and a Verified tip are not an ancestry proof. Even
/// inconsistent low-level status labels cannot hide an unsettled ancestor
/// from delegated validation (normal demotion cascades to descendants).
#[tokio::test]
async fn delegated_verified_tip_requires_every_ancestor_verified() {
    for status in [VerificationStatus::Unverified, VerificationStatus::Failed] {
        let fx = fixture().await;
        let latest = advance(&fx.identity, "identity-v2").await;
        let claim = fx.via_identity(&fx.tips().await, &latest).await;
        let ancestor = &fx.i1[0];
        fx.engine()
            .update_verification_status(ancestor, status)
            .await
            .unwrap();
        assert_eq!(
            fx.engine()
                .get_verification_status(&latest[0])
                .await
                .unwrap(),
            VerificationStatus::Unverified,
            "demotion must invalidate dependent labels"
        );
        // A missing Verified proof is never accepted, even if a cached projection exists.
        assert!(!matches!(fx.validate(&claim).await, Ok(true)));
        if status == VerificationStatus::Unverified {
            fx.identity.verify().await.unwrap();
            fx.accept(&claim, "reverification restores complete ancestry")
                .await;
        } else {
            fx.identity.verify().await.unwrap();
            assert_eq!(
                fx.engine()
                    .get_verification_status(&latest[0])
                    .await
                    .unwrap(),
                VerificationStatus::Failed
            );
            fx.reject(&claim, "Failed ancestor remains terminal").await;
        }
    }
}

/// Clearing a disposable projection must reconstruct a Verified parent's
/// state, never supply an empty floor for its descendant.
#[tokio::test]
async fn verified_parent_cache_miss_rebuilds_floor() {
    let fx = fixture().await;
    let parent = fx.via_identity(&fx.tips().await, &fx.i1).await;
    let parent = fx.accept(&parent, "advanced parent").await;
    fx.engine().clear_derived_store_state().await.unwrap();
    let child = fx.via_identity(&[parent], &fx.i0).await;
    fx.reject(&child, "cold Verified parent still pins i1")
        .await;
}

#[tokio::test]
async fn published_projection_cannot_promote_unverified_parent() {
    let fx = fixture().await;
    let parent = fx.via_identity(&fx.tips().await, &fx.i1).await;
    assert!(
        fx.validate(&parent).await.unwrap(),
        "validation publishes projection"
    );
    let parent_id = parent.id();
    // Build before storing: fixture snapshot reads auto-verify raw tips.
    let child = fx
        .via_identity(std::slice::from_ref(&parent_id), &fx.i0)
        .await;
    fx.engine().put(parent).await.unwrap();
    assert_eq!(
        fx.engine()
            .get_verification_status(&parent_id)
            .await
            .unwrap(),
        VerificationStatus::Unverified
    );
    let mut projection = DerivedFloors::for_entry(fx.engine(), &child);
    assert!(
        matches!(projection.prepare(&child).await, Err(Error::Auth(e))
        if e.is_delegated_tree_unsynced())
    );
    fx.engine()
        .update_verification_status(&parent_id, VerificationStatus::Verified)
        .await
        .unwrap();
    projection.prepare(&child).await.unwrap();
    assert_eq!(
        projection.floor_for(fx.identity.root_id()),
        crate::Snapshot::from(fx.i1)
    );
}

// The metadata is signed but untrusted: a data-store tip cannot erase the
// authenticated settings carried by its main parents.
#[tokio::test]
async fn non_settings_pin_cannot_promote_unsigned_child() {
    let fx = fixture().await;
    let parent = fx.direct(&fx.tips().await).await;
    let parent_id = fx.accept(&parent, "data parent").await;
    let child = fx
        .data_entry_with_pin(
            std::slice::from_ref(&parent_id),
            std::slice::from_ref(&parent_id),
        )
        .await;
    assert_eq!(fx.submit_remote(child).await, VerificationStatus::Failed);
}

#[tokio::test]
async fn revoked_signer_cannot_pin_old_settings_below_revocation() {
    let fx = fixture().await;
    let signer = PrivateKey::generate();
    let txn = fx.target.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_auth_key(
            &signer.public_key(),
            AuthKey::active(Some("temporary"), Permission::Write(5)),
        )
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let (old_pin, _) = fx.pinned_settings().await;
    let before = fx.tips().await;
    let key = SigKey::from_pubkey(&signer.public_key());
    let sibling = Fixture::sign(
        fx.data_entry_with_pin(&before, &old_pin).await,
        key.clone(),
        &signer,
    );

    let txn = fx.target.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .revoke_auth_key(&signer.public_key())
        .await
        .unwrap();
    let revocation = txn.commit().await.unwrap();
    // Sibling's parents predate revocation even though the verifier has seen it.
    assert_eq!(
        fx.submit_remote(sibling).await,
        VerificationStatus::Verified
    );
    let child = Fixture::sign(
        fx.data_entry_with_pin(&[revocation], &old_pin).await,
        key,
        &signer,
    );
    assert_eq!(fx.submit_remote(child).await, VerificationStatus::Failed);
}

#[tokio::test]
async fn missing_main_ancestor_defers_forged_pin_decision_until_retry() {
    let fx = fixture().await;
    let missing_parent = fx.direct(&fx.tips().await).await;
    // Keep the forged-pin verdict independent of the height rule even though
    // this parent is deliberately not stored until after the first attempt.
    let child = Entry::builder(fx.target.root_id().clone())
        .add_parent(missing_parent.id())
        .set_height(missing_parent.height() + 1)
        .set_subtree_data("data", b"unsigned forged-pin")
        .set_metadata(
            serde_json::to_vec(&serde_json::json!({
                "settings_tips": [missing_parent.id()], "entropy": null,
            }))
            .unwrap(),
        )
        .build()
        .unwrap();
    let child_id = child.id();
    assert_eq!(
        fx.submit_remote(child).await,
        VerificationStatus::Unverified
    );
    assert_eq!(
        fx.submit_remote(missing_parent).await,
        VerificationStatus::Verified
    );
    fx.target.verify().await.unwrap();
    assert_eq!(
        fx.engine()
            .get_verification_status(&child_id)
            .await
            .unwrap(),
        VerificationStatus::Failed
    );
}

#[tokio::test]
async fn settings_write_pins_pre_write_frontier_not_own_tip() {
    let fx = fixture().await;
    let (prior, _) = fx.pinned_settings().await;
    // A signed settings write against the authentic pre-write pin is valid.
    let subtree_parents = prior.clone();
    let mut settings = Doc::new();
    settings.set("name", "new");
    let data = serde_json::to_vec(&settings).unwrap();
    // Build the two variants with identical causal main parents.
    let parents = fx.tips().await;
    let height = fx.height_after(&parents).await;
    let metadata = |tips: &[ID]| {
        serde_json::to_vec(&serde_json::json!({"settings_tips": tips, "entropy": null})).unwrap()
    };
    let valid = Fixture::sign(
        Entry::builder(fx.target.root_id().clone())
            .set_height(height)
            .set_parents(parents.clone())
            .set_subtree_data(SETTINGS, data.clone())
            .set_subtree_parents(SETTINGS, subtree_parents.clone())
            .set_metadata(metadata(&prior))
            .build()
            .unwrap(),
        SigKey::from_pubkey(&fx.target_admin.public_key()),
        &fx.target_admin,
    );
    assert_eq!(fx.submit_remote(valid).await, VerificationStatus::Verified);
    // Pinning the as-yet-uncommitted settings write itself must not grant it authority.
    let own = Entry::builder(fx.target.root_id().clone())
        .set_height(height)
        .set_parents(parents)
        .set_subtree_data(SETTINGS, data)
        .set_subtree_parents(SETTINGS, subtree_parents)
        .set_metadata(metadata(&[]))
        .build()
        .unwrap();
    let child = Fixture::sign(
        own,
        SigKey::from_pubkey(&fx.target_admin.public_key()),
        &fx.target_admin,
    );
    assert_eq!(fx.submit_remote(child).await, VerificationStatus::Failed);
}

#[tokio::test]
async fn non_genesis_settings_write_cannot_bootstrap_its_own_signer() {
    let instance = new_instance().await;
    let backend = instance.require_local_engine().unwrap();
    let root = Entry::root_builder().build().unwrap();
    let root_id = root.id();
    backend.put(root).await.unwrap();
    backend
        .update_verification_status(&root_id, VerificationStatus::Verified)
        .await
        .unwrap();
    let signer = PrivateKey::generate();
    let mut auth = AuthSettings::new();
    auth.add_key(
        &signer.public_key(),
        AuthKey::active(Some("new"), Permission::Admin(0)),
    )
    .unwrap();
    let mut settings = Doc::new();
    settings.set("auth", auth.as_doc().clone());
    let entry = Entry::builder(root_id.clone())
        .add_parent(root_id.clone())
        .set_height(1)
        .set_subtree_data(SETTINGS, serde_json::to_vec(&settings).unwrap())
        .set_metadata(
            serde_json::to_vec(&serde_json::json!({"settings_tips": [], "entropy": null})).unwrap(),
        )
        .build()
        .unwrap();
    let entry = Fixture::sign(entry, SigKey::from_pubkey(&signer.public_key()), &signer);
    let id = entry.id();
    instance
        .put_remote_entries(&root_id, vec![entry])
        .await
        .unwrap();
    assert_eq!(
        backend.get_verification_status(&id).await.unwrap(),
        VerificationStatus::Failed
    );
}

#[tokio::test]
async fn scoped_authority_retries_source_evidence_and_preserves_historical_floor() {
    use crate::{
        Snapshot,
        database::scoped::{Decision, ScopedOutcome, Selection, WatchTarget},
    };
    let fx = fixture().await;
    let advanced = fx.via_identity(&fx.tips().await, &fx.i1).await;
    let cut = Snapshot::from([advanced.id()]);
    assert_eq!(
        fx.submit_remote(advanced.clone()).await,
        VerificationStatus::Verified
    );
    // A pending decision can arrive without either accepted frontier moving.
    fx.target
        .verify_scoped(
            &Snapshot::from([fx.target.root_id().clone()]),
            Selection::All,
        )
        .await
        .unwrap();
    let captured = fx.target.live_auth_settings().await.unwrap();
    // Persist the pending decision before subscribing so the initial probe
    // cannot itself leave a queued target wakeup.
    let pending = fx.target.verify_scoped(&cut, Selection::All).await.unwrap();
    let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
    let watch = fx
        .target
        .on_write_scoped(
            WatchTarget::Fixed(cut.clone()),
            Selection::All,
            move |report, _| {
                send.send(report.clone()).unwrap();
                async { Ok(()) }
            },
        )
        .await
        .unwrap();
    let timeout = std::time::Duration::from_secs(5);
    let before = tokio::time::timeout(timeout, receive.recv())
        .await
        .expect("initial fixed-cut report")
        .unwrap();
    assert_eq!(before, pending);
    assert_eq!(before.original, cut);
    assert_eq!(
        before.outcome,
        ScopedOutcome::Pending,
        "legacy labels are not scoped evidence"
    );
    assert!(matches!(
        before.entries[&advanced.id()].shared,
        Decision::Pending(_)
    ));
    assert!(
        captured
            .resolve(
                &fx.target_admin.public_key(),
                &SigKey::from_pubkey(&fx.target_admin.public_key()),
                &fx.instance
            )
            .await
            .is_err()
    );
    assert!(fx.target.current_permission().await.is_err());
    // Only the identity tree publishes evidence; the target watch must retry on its own.
    assert_eq!(
        fx.identity
            .verify_scoped(&Snapshot::from(&fx.i1), Selection::All)
            .await
            .unwrap()
            .outcome,
        ScopedOutcome::FullCutSettled
    );
    let settled = tokio::time::timeout(timeout, receive.recv())
        .await
        .expect("fixed-cut report after identity evidence publication")
        .unwrap();
    assert_eq!(settled.original, cut);
    assert_eq!(settled.outcome, ScopedOutcome::FullCutSettled);
    drop(watch);

    assert!(fx.target.current_permission().await.unwrap().can_admin());
    let regressed = fx.via_identity(&[advanced.id()], &fx.i0).await;
    assert_eq!(
        fx.submit_remote(regressed.clone()).await,
        VerificationStatus::Failed
    );
    let report = fx
        .target
        .verify_scoped(&Snapshot::from([regressed.id()]), Selection::All)
        .await
        .unwrap();
    assert_eq!(report.outcome, ScopedOutcome::InvalidContext);
    assert!(matches!(
        report.entries[&regressed.id()].shared,
        Decision::Invalid(_)
    ));
}

#[tokio::test]
async fn live_authority_rejects_legacy_cut_after_ordinary_publication() {
    let fx = fixture().await;
    let before = fx.target.snapshot().await.unwrap();
    advance(&fx.target, "new policy revision").await;
    assert!(fx.target.live_auth_settings_at(&before).await.is_err());
}

#[tokio::test]
async fn scoped_mixed_revocation_rejects_descendant_with_old_settings_pin() {
    use crate::{
        Snapshot,
        database::scoped::{Decision, ScopedOutcome, Selection},
    };
    let fx = fixture().await;
    fx.identity
        .verify_scoped(&Snapshot::from(&fx.i1), Selection::All)
        .await
        .unwrap();
    let pubkey = fx.member.public_key();
    let tx = fx.target.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(
            &pubkey,
            AuthKey::active(Some("direct-member"), Permission::Write(5)),
        )
        .await
        .unwrap();
    let grant = tx.commit().await.unwrap();
    let member_db = fx.target.clone().with_key(fx.member.clone());
    #[cfg(all(unix, feature = "service"))]
    let member_key = crate::DatabaseKey::new(fx.member.clone());
    #[cfg(all(unix, feature = "service"))]
    let reader = crate::state::StateReader::new(&fx.instance, &member_key);
    #[cfg(all(unix, feature = "service"))]
    assert_eq!(
        reader
            .read_current_doc(fx.target.root_id(), SETTINGS)
            .await
            .unwrap()
            .context
            .snapshot(),
        &Snapshot::from([grant.clone()]),
    );
    assert_eq!(
        member_db.current_permission().await.unwrap(),
        Permission::Write(5)
    );

    // Prepare the native revocation delta once; add an unrelated ordinary
    // contribution with an impossible parent and sign the complete bundle.
    let tx = fx.target.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .revoke_auth_key(&pubkey)
        .await
        .unwrap();
    let delta = tx.get_local_data::<Doc>(SETTINGS).unwrap().unwrap();
    let metadata =
        serde_json::to_vec(&serde_json::json!({"settings_tips": [grant.clone()], "entropy": null}))
            .unwrap();
    let revocation = Entry::builder(fx.target.root_id().clone())
        .set_parents(vec![grant.clone()])
        .set_height(fx.height_after(std::slice::from_ref(&grant)).await)
        .set_subtree_data(SETTINGS, serde_json::to_vec(&delta).unwrap())
        .set_subtree_parents(SETTINGS, vec![grant.clone()])
        .set_subtree_parents("other", vec![ID::from_bytes("absent-ordinary-parent")])
        .set_metadata(metadata)
        .build()
        .unwrap();
    let revocation = Fixture::sign(
        revocation,
        SigKey::from_pubkey(&fx.target_admin.public_key()),
        &fx.target_admin,
    );
    assert_eq!(
        fx.submit_remote(revocation.clone()).await,
        VerificationStatus::Failed
    );
    let stale = fx
        .data_entry_with_pin(&[revocation.id()], std::slice::from_ref(&grant))
        .await;
    let stale = Fixture::sign(stale, SigKey::from_pubkey(&pubkey), &fx.member);
    assert_eq!(
        fx.submit_remote(stale.clone()).await,
        VerificationStatus::Failed
    );
    let report = fx
        .target
        .verify_scoped(&Snapshot::from([stale.id()]), Selection::All)
        .await
        .unwrap();
    assert_eq!(report.entries[&revocation.id()].shared, Decision::Accepted);
    assert!(matches!(
        report.entries[&revocation.id()].stores["other"],
        Decision::Invalid(_)
    ));
    assert!(matches!(
        report.entries[&stale.id()].shared,
        Decision::Invalid(_)
    ));
    assert_eq!(report.outcome, ScopedOutcome::InvalidContext);
    assert_eq!(
        fx.target.snapshot().await.unwrap(),
        Snapshot::from([grant.clone()])
    );
    assert!(
        member_db.current_permission().await.is_err(),
        "live authority must not use the stale legacy display prefix"
    );
    #[cfg(all(unix, feature = "service"))]
    {
        use crate::state::{StateError, StateReader};

        assert!(matches!(
            reader.read_current_doc(fx.target.root_id(), SETTINGS).await,
            Err(Error::State(StateError::Denied))
        ));
        let owner = crate::DatabaseKey::new(fx.target_admin.clone());
        let computed = StateReader::new(&fx.instance, &owner)
            .read_current_doc(fx.target.root_id(), SETTINGS)
            .await
            .unwrap();
        assert_eq!(
            computed.context.snapshot(),
            &Snapshot::from([grant.clone()])
        );
    }
    let unrelated = Database::create(&fx.instance, PrivateKey::generate(), Doc::new())
        .await
        .unwrap();
    fx.instance
        .demote_to_unverified(unrelated.root_id(), unrelated.root_id())
        .await
        .unwrap();
    assert!(
        member_db.current_permission().await.is_err(),
        "losing scoped proofs must not resurrect a revoked live grant"
    );
    assert!(fx.target.current_permission().await.unwrap().can_admin());
    // The target borrowed scoped proof from the Identity, unlike the
    // unrelated tree. Its old shared cut must now be rebuilt as well.
    fx.instance
        .demote_to_unverified(fx.identity.root_id(), fx.identity.root_id())
        .await
        .unwrap();
    assert!(fx.target.current_permission().await.is_err());
    let backend = fx.instance.require_local_engine().unwrap();
    backend.reset_local_verification().await.unwrap();
    assert!(member_db.current_permission().await.is_err());
    assert_eq!(
        backend
            .scoped_required_snapshot(
                fx.target.root_id(),
                backend.scoped_generation().await.unwrap()
            )
            .await
            .unwrap(),
        Snapshot::from([revocation.id()])
    );
    fx.identity
        .verify_scoped(&Snapshot::from(&fx.i1), Selection::All)
        .await
        .unwrap();
    fx.target
        .verify_scoped(&Snapshot::from([grant.clone()]), Selection::All)
        .await
        .unwrap();
    assert!(
        member_db.current_permission().await.is_err(),
        "rechecking an older cut does not restore live authority"
    );
    assert_eq!(
        fx.target
            .verify_scoped(&Snapshot::from([revocation.id()]), Selection::All)
            .await
            .unwrap()
            .outcome,
        ScopedOutcome::FullCutSettled
    );
    assert!(fx.target.current_permission().await.unwrap().can_admin());
    assert!(member_db.current_permission().await.is_err());
    assert!(
        backend
            .scoped_required_snapshot(
                fx.target.root_id(),
                backend.scoped_generation().await.unwrap()
            )
            .await
            .unwrap()
            .is_empty()
    );

    assert_eq!(
        fx.target
            .verify_scoped(&Snapshot::from([grant]), Selection::All)
            .await
            .unwrap()
            .outcome,
        ScopedOutcome::FullCutSettled
    );
}

#[tokio::test]
async fn scoped_source_revocation_removes_state_fallback_before_adoption() {
    use crate::{
        Snapshot,
        database::{
            DatabaseKey,
            scoped::{ScopedOutcome, Selection},
        },
        state::{ReadContext, ReadScope, StateError, StateReader},
    };
    let fx = fixture().await;
    let prior = fx.via_identity(&fx.tips().await, &fx.i1).await;
    let key = DatabaseKey::with_identity(fx.member.clone(), prior.auth().key.clone());
    let reader = StateReader::new(&fx.instance, &key);
    let live = fx.target.clone().with_key(key.clone());
    let before_grant = ReadContext::at(
        fx.target.root_id().clone(),
        Snapshot::from([fx.target.root_id().clone()]),
        ReadScope::Verified,
    );
    assert!(live.current_permission().await.is_ok());
    assert_eq!(
        fx.submit_remote(prior.clone()).await,
        VerificationStatus::Verified
    );
    let granted = reader
        .capture(fx.target.root_id(), ReadScope::Verified)
        .await
        .unwrap();
    assert_eq!(granted.snapshot(), &Snapshot::from([prior.id()]));
    assert_eq!(
        reader
            .read_doc(&before_grant, SETTINGS)
            .await
            .unwrap()
            .context,
        before_grant,
        "the adopted live grant permits a cut without its own grant"
    );
    let tx = fx.identity.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .revoke_auth_key(&fx.member_pub)
        .await
        .unwrap();
    let delta = tx.get_local_data::<Doc>(SETTINGS).unwrap().unwrap();
    let metadata =
        serde_json::to_vec(&serde_json::json!({"settings_tips": fx.i1, "entropy": null})).unwrap();
    let revocation = Entry::builder(fx.identity.root_id().clone())
        .set_parents(fx.i1.clone())
        .set_height(fx.height_after(&fx.i1).await)
        .set_subtree_data(SETTINGS, serde_json::to_vec(&delta).unwrap())
        .set_subtree_parents(SETTINGS, fx.i1.clone())
        .set_subtree_parents("data", vec![ID::from_bytes("absent-source-store-parent")])
        .set_metadata(metadata)
        .build()
        .unwrap();
    let identity_admin = fx.instance.signing_key().unwrap();
    let revocation = Fixture::sign(
        revocation,
        SigKey::from_pubkey(&identity_admin.public_key()),
        identity_admin,
    );
    fx.instance
        .put_remote_entries(fx.identity.root_id(), vec![revocation.clone()])
        .await
        .unwrap();
    assert_eq!(
        fx.identity.snapshot().await.unwrap(),
        Snapshot::from(&fx.i1)
    );
    assert_eq!(
        fx.identity
            .verify_scoped(&Snapshot::from([revocation.id()]), Selection::All)
            .await
            .unwrap()
            .outcome,
        ScopedOutcome::FullCutSettled
    );
    assert!(
        live.current_permission().await.is_err(),
        "live delegation follows current shared authority, not the caller's old source cut"
    );
    assert_eq!(
        fx.target.snapshot().await.unwrap(),
        *granted.snapshot(),
        "the target has not adopted the revocation"
    );
    assert!(matches!(
        reader.read_doc(&before_grant, SETTINGS).await,
        Err(Error::State(StateError::Denied))
    ));
    assert_eq!(
        reader.read_doc(&granted, SETTINGS).await.unwrap().context,
        granted,
        "a requested cut with its own historical grant remains readable"
    );
    assert_eq!(
        fx.target
            .verify_scoped(&Snapshot::from([prior.id()]), Selection::All)
            .await
            .unwrap()
            .outcome,
        ScopedOutcome::FullCutSettled
    );
}
