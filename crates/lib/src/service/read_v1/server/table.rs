//! Internal bridge to one bounded Table result. No wire operation selects it yet.

use crate::{
    Snapshot,
    state::bounded::{DeltaPage, DeltaRequest, Page, PageRequest},
};

use super::{OBJECT_BYTES, ReadError, ReadExecution, engine_error};

impl ReadExecution<'_> {
    #[cfg_attr(not(test), expect(dead_code, reason = "pending Table request binding"))]
    async fn table_page(
        &self,
        at: &Snapshot,
        store: &str,
        request: PageRequest<'_>,
    ) -> Result<Page, ReadError> {
        check_payload_budget(request.bytes)?;
        let result = self
            .reader
            .read_table_page(&self.plan.context(at), store, self.limits, request)
            .await
            .map_err(engine_error)?;
        self.recheck_store(store)?;
        Ok(result)
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "pending Table request binding"))]
    async fn table_delta(
        &self,
        before: &Snapshot,
        after: &Snapshot,
        store: &str,
        request: DeltaRequest<'_>,
    ) -> Result<DeltaPage, ReadError> {
        check_payload_budget(request.bytes)?;
        let result = self
            .reader
            .read_table_delta(
                &self.plan.context(before),
                &self.plan.context(after),
                store,
                self.limits,
                request,
            )
            .await
            .map_err(engine_error)?;
        self.recheck_store(store)?;
        Ok(result)
    }
}

// Raw key/value bytes only. The eventual encoder must independently bound
// the encoded body and recheck admission/deadline during delivery.
fn check_payload_budget(bytes: usize) -> Result<(), ReadError> {
    if bytes > OBJECT_BYTES {
        return Err(ReadError::Limit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    use crate::{
        Database, DatabaseKey, Instance, NewAccount, auth::crypto::generate_keypair,
        backend::database::InMemory, crdt::Doc, state::StateOperation, store::Table,
    };

    use super::{
        super::{Operation, Plan},
        *,
    };

    #[tokio::test]
    async fn table_adapter_keeps_cuts_limits_and_admission() -> crate::Result<()> {
        let (instance, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("v1-admin"),
        )
        .await?;
        let private = generate_keypair().0;
        let db = Database::create(&instance, private.clone(), Doc::new()).await?;
        let key = DatabaseKey::new(private);
        let tx = db.new_transaction().await?;
        let rows = tx.get_store::<Table<String>>("rows").await?;
        rows.set("a", "old".into()).await?;
        rows.set("z", "same".into()).await?;
        let before = Snapshot::from([tx.commit().await?]);
        let tx = db.new_transaction().await?;
        tx.get_store::<Table<String>>("rows")
            .await?
            .set("a", "new".into())
            .await?;
        let after = Snapshot::from([tx.commit().await?]);
        let plan = Plan {
            database: db.root_id().clone(),
            key: key.public_key(),
            identity: key.identity().clone(),
            operation: Operation::Capture, // No Table proof DTO exists yet.
        };
        let execute = ReadExecution::new(&instance, None, &plan).unwrap();
        let page = |bytes, cursor| PageRequest {
            rows: 1,
            bytes,
            cursor,
        };
        let delta = DeltaRequest {
            rows: 1,
            bytes: 11,
            cursor: None,
        };
        let first = execute
            .table_page(&before, "rows", page(7, None))
            .await
            .unwrap();
        assert_eq!(first.rows, [(b"a".to_vec(), b"\"old\"".to_vec())]);
        assert!(matches!(
            execute
                .table_page(&after, "rows", page(7, first.next.as_ref()))
                .await,
            Err(ReadError::InvalidBoundary)
        ));
        let last = execute
            .table_page(&before, "rows", page(7, first.next.as_ref()))
            .await
            .unwrap();
        assert_eq!(last.rows, [(b"z".to_vec(), b"\"same\"".to_vec())]);
        assert!(last.next.is_none());
        assert!(matches!(
            execute
                .table_page(&before, "rows", page(OBJECT_BYTES + 1, None))
                .await,
            Err(ReadError::Limit)
        ));
        let changes = execute
            .table_delta(&before, &after, "rows", delta)
            .await
            .unwrap();
        assert_eq!(
            changes.rows,
            [(
                b"a".to_vec(),
                Some(b"\"old\"".to_vec()),
                Some(b"\"new\"".to_vec())
            )]
        );
        assert!(changes.next.is_none());

        // Admission initially accepts, then revokes before the adapter returns.
        for is_delta in [false, true] {
            let calls = AtomicUsize::new(0);
            let admit = move |_: &crate::ID, op: StateOperation<'_>| {
                assert!(matches!(op, StateOperation::ReadDoc { store: "rows" }));
                calls.fetch_add(1, Relaxed) == 0
            };
            let execute = ReadExecution::new(&instance, Some(&admit), &plan).unwrap();
            if is_delta {
                assert!(matches!(
                    execute.table_delta(&before, &after, "rows", delta).await,
                    Err(ReadError::Refused)
                ));
            } else {
                assert!(matches!(
                    execute.table_page(&before, "rows", page(7, None)).await,
                    Err(ReadError::Refused)
                ));
            }
        }
        Ok(())
    }
}
