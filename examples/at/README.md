# Snapshot Bookmark

Save a note in SQLite, bookmark and preview an edit to the draft, then reopen
after the writer exits. From the repository root, with dependencies already
cached:

```sh
cargo run --locked --offline -p example-at
```

Each run uses a fresh temporary directory and synthetic data. The first process
commits a draft and bookmarks the database root and the complete
`Database::snapshot()` from the default Verified handle. It stages the sent
status and receipt at that snapshot, reads them through the staged Stores, and
drops the preview. Fresh current reads still see the draft, no receipt or
request marker, and the same tips.

The demo retains the reviewed request in `bookmark.json` before committing.
With only one writer, it checks the root and full snapshot, then restages the
same edit in a fresh transaction at that base. One signed Entry contains the
status, delivery receipt, and a marker keyed by the stable request ID in the
note's receipts Store. The marker records the reviewed root, base and payload.
The demo discards the successful `commit()` return ID; errors still propagate.

After the writer exits, a second process reopens the SQLite file, logs in to the
disposable passwordless account, and opens the database by root ID. It reads the
saved view with `new_transaction_at` and the current view with
`new_transaction`, without committing. For recovery it checks the request marker
in verified current data **before** comparing the base: the request's own
commit advanced the head. A match means the edit was recorded, not that it
should run again. The same ID with a different payload is refused, as is an
unrecorded request at the old base. All three checks leave the tips and values
unchanged.

```text
preview=sent receipt=present | discarded: current=draft receipt=absent
reviewed edit committed; returned Entry ID discarded
saved=draft receipt=absent | now=sent receipt=present
matching request: recorded; no second commit
same request ID, changed payload: refused
unrecorded request at old base: stale; refused
history unavailable (EntryNotFound), not a missing key (KeyNotFound)
```

A well-formed but unstored tip fails when opening the historical transaction
(`BackendError::EntryNotFound`). An absent receipt in an available view fails
when looking up its key (`StoreError::KeyNotFound`). The example does not fall
back to the current view when a bookmarked tip is unavailable.

This review check is application policy, not a lock or a compare-and-swap.
Another writer could advance the head after the check but before the commit;
the transaction would still name the reviewed parents. A missing marker or a
failed read after an unknown commit result is not permission to retry. The demo
makes no distributed exactly-once guarantee and performs no actual delivery.

A bookmark is neither an access grant nor a history log. It names a view; it
does not carry the Entries needed to reconstruct it. The demo deletes the
temporary directory, including the sidecar, when it finishes.
