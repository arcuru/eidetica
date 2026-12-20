//! Internal bridge to one bounded Table result.

use crate::{
    Snapshot,
    service::read_v1::table_body::{Budget, Encoded, Mode, TableRecord, check_key, encode_prefix},
    state::bounded::{Cursor, DeltaCursor, DeltaRequest, PageRequest},
};

use super::{OBJECT_BYTES, ReadError, ReadExecution, check_deadline, engine_error};

impl ReadExecution<'_> {
    // `position` must come from the matching authenticated Table request.
    pub(super) async fn table_page(
        &self,
        at: &Snapshot,
        store: &str,
        budget: Budget,
        position: Option<&[u8]>,
    ) -> Result<Encoded, ReadError> {
        check_request(budget, position)?;
        let context = self.plan.context(at);
        let cursor = position.map(|key| Cursor::at(context.clone(), store, key));
        let result = self
            .reader
            .read_table_page_with_cut_mask(
                &context,
                store,
                self.limits,
                PageRequest {
                    rows: budget.rows,
                    bytes: budget.bytes,
                    cursor: cursor.as_ref(),
                },
                |hide| self.set_cut_mask(hide),
            )
            .await
            .map_err(table_error)?;
        let output = encode_prefix(
            Mode::Page,
            budget,
            position,
            result.rows.into_iter().map(|(key, new_json)| TableRecord {
                key: Some(key),
                old_json: None,
                new_json: Some(new_json),
            }),
            result.next.is_some(),
            || check_deadline(self.limits.deadline),
        )?;
        self.recheck_store(store)?;
        Ok(output)
    }

    // `position` must come from the matching authenticated Table request.
    pub(super) async fn table_delta(
        &self,
        before: &Snapshot,
        after: &Snapshot,
        store: &str,
        budget: Budget,
        position: Option<&[u8]>,
    ) -> Result<Encoded, ReadError> {
        check_request(budget, position)?;
        let before = self.plan.context(before);
        let after = self.plan.context(after);
        let cursor = position.map(|key| DeltaCursor::at(before.clone(), after.clone(), store, key));
        let result = self
            .reader
            .read_table_delta_with_cut_mask(
                &before,
                &after,
                store,
                self.limits,
                DeltaRequest {
                    rows: budget.rows,
                    bytes: budget.bytes,
                    cursor: cursor.as_ref(),
                },
                |hide| self.set_cut_mask(hide),
            )
            .await
            .map_err(table_error)?;
        let output = encode_prefix(
            Mode::Delta,
            budget,
            position,
            result
                .rows
                .into_iter()
                .map(|(key, old_json, new_json)| TableRecord {
                    key: Some(key),
                    old_json,
                    new_json,
                }),
            result.next.is_some(),
            || check_deadline(self.limits.deadline),
        )?;
        self.recheck_store(store)?;
        Ok(output)
    }
}

fn check_request(budget: Budget, position: Option<&[u8]>) -> Result<(), ReadError> {
    // The same allowance is a safe raw cap: encoded bytes always cost more.
    // Proof planning must also enforce the negotiated effective object cap.
    budget.check(OBJECT_BYTES)?;
    if let Some(key) = position {
        check_key(key)?;
    }
    Ok(())
}

fn table_error(error: crate::Error) -> ReadError {
    match engine_error(error) {
        ReadError::StoreNotFound => ReadError::Unsupported,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    use crate::{
        Database, DatabaseKey, Instance, NewAccount,
        auth::crypto::generate_keypair,
        backend::database::InMemory,
        crdt::Doc,
        service::read_v1::table_body::{Decoder, Disposition},
        state::StateOperation,
        store::Table,
    };

    use super::{
        super::{Instant, Operation, Plan, WORK_TIMEOUT},
        *,
    };

    #[tokio::test]
    async fn table_encoded_prefix_resumes_without_skipping_native_rows() -> crate::Result<()> {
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
        rows.set("", "x".into()).await?;
        rows.set("a", "x".into()).await?;
        rows.set("z", "x".into()).await?;
        let before = Snapshot::from([tx.commit().await?]);
        let tx = db.new_transaction().await?;
        let rows = tx.get_store::<Table<String>>("rows").await?;
        rows.set("", "y".into()).await?;
        rows.set("a", "y".into()).await?;
        rows.delete("z").await?;
        let after = Snapshot::from([tx.commit().await?]);
        let plan = Plan {
            database: db.root_id().clone(),
            key: key.public_key(),
            identity: key.identity().clone(),
            operation: Operation::Capture, // This test calls the native adapters directly.
        };
        let cuts = (plan.context(&before), plan.context(&after));
        let execute = || {
            ReadExecution::new(&instance, None, &plan, Instant::now() + WORK_TIMEOUT, None).unwrap()
        };
        let reference = execute();
        let native_page = reference
            .reader
            .read_table_page(
                &cuts.0,
                "rows",
                reference.limits,
                PageRequest {
                    rows: 3,
                    bytes: 11,
                    cursor: None,
                },
            )
            .await?;
        assert_eq!(native_page.rows.len(), 3);
        assert!(native_page.next.is_none());
        let native_delta = reference
            .reader
            .read_table_delta(
                &cuts.0,
                &cuts.1,
                "rows",
                reference.limits,
                DeltaRequest {
                    rows: 3,
                    bytes: 14,
                    cursor: None,
                },
            )
            .await?;
        assert_eq!(native_delta.rows.len(), 2); // Raw cap leaves out z.
        assert!(native_delta.next.is_some());
        let full_delta = reference
            .reader
            .read_table_delta(
                &cuts.0,
                &cuts.1,
                "rows",
                reference.limits,
                DeltaRequest {
                    rows: 3,
                    bytes: 64,
                    cursor: None,
                },
            )
            .await?;
        assert_eq!(full_delta.rows.len(), 3);
        assert!(full_delta.next.is_none());

        for (mode, bytes) in [(Mode::Page, 11), (Mode::Delta, 14)] {
            let budget = Budget { rows: 3, bytes };
            let mut position = None;
            let mut rows = Vec::new();
            for index in 0..3 {
                let execution = execute(); // Fresh deadline per native call.
                let output = match mode {
                    Mode::Page => {
                        execution
                            .table_page(&before, "rows", budget, position.as_deref())
                            .await
                    }
                    Mode::Delta => {
                        execution
                            .table_delta(&before, &after, "rows", budget, position.as_deref())
                            .await
                    }
                }
                .unwrap();
                let mut decoder =
                    Decoder::new(mode, budget, position.as_deref(), OBJECT_BYTES, 2).unwrap();
                for chunk in output.body.chunks(2) {
                    decoder.push(chunk).unwrap();
                }
                assert_eq!(output.completion.rows, 1);
                rows.extend(decoder.finish(&output.completion).unwrap());
                match output.completion.disposition {
                    Disposition::More(key) => {
                        assert!(index < 2);
                        assert_eq!(key, if index == 0 { b"".as_slice() } else { b"a" });
                        position = Some(key);
                    }
                    Disposition::Exhausted => assert_eq!(index, 2),
                }
            }
            let actual: Vec<_> = rows
                .into_iter()
                .map(|r| (r.key.unwrap(), r.old_json, r.new_json))
                .collect();
            match mode {
                Mode::Page => assert_eq!(
                    actual,
                    native_page
                        .rows
                        .iter()
                        .map(|(key, value)| (key.clone(), None, Some(value.clone())))
                        .collect::<Vec<_>>()
                ),
                Mode::Delta => assert_eq!(actual, full_delta.rows),
            }
        }

        assert!(matches!(
            execute()
                .table_page(&before, "rows", Budget { rows: 3, bytes: 7 }, None)
                .await,
            Err(ReadError::Limit)
        ));
        let budget = Budget { rows: 1, bytes: 32 };
        let empty = execute()
            .table_delta(&after, &after, "rows", budget, None)
            .await
            .unwrap();
        assert!(empty.body.is_empty());
        assert_eq!(empty.completion.rows, 0);
        assert_eq!(empty.completion.disposition, Disposition::Exhausted);
        assert!(matches!(
            execute().table_page(&before, "missing", budget, None).await,
            Err(ReadError::Unsupported)
        ));
        assert!(matches!(
            execute()
                .table_delta(&before, &after, "missing", budget, None)
                .await,
            Err(ReadError::Unsupported)
        ));

        // Admission initially accepts, then revokes before the adapter returns.
        for is_delta in [false, true] {
            let calls = AtomicUsize::new(0);
            let admit = move |_: &crate::ID, op: StateOperation<'_>| {
                assert!(matches!(op, StateOperation::ReadDoc { store: "rows" }));
                calls.fetch_add(1, Relaxed) == 0
            };
            let execute = ReadExecution::new(
                &instance,
                Some(&admit),
                &plan,
                Instant::now() + WORK_TIMEOUT,
                None,
            )
            .unwrap();
            if is_delta {
                assert!(matches!(
                    execute
                        .table_delta(&before, &after, "rows", budget, None)
                        .await,
                    Err(ReadError::Refused)
                ));
            } else {
                assert!(matches!(
                    execute.table_page(&before, "rows", budget, None).await,
                    Err(ReadError::Refused)
                ));
            }
        }
        Ok(())
    }
}
