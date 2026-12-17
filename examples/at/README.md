# Snapshot Bookmark

Save a note in SQLite, bookmark the draft, then reopen that view after the
writer exits. From the repository root, with dependencies already cached:

```sh
cargo run --locked --offline -p example-at
```

Each run uses a fresh temporary directory and synthetic data. The first process
commits a draft, writes `bookmark.json` with the database root and the complete
`Database::snapshot()` from the default Verified handle, then commits the sent
status and delivery receipt together. After it exits, a second process reopens
the same SQLite file, logs in to the disposable passwordless account, and opens
the database by its root ID.

The reader uses `new_transaction_at` for the saved view and `new_transaction`
for the current view. Each transaction reads both Stores without committing.

```text
saved=draft receipt=absent | now=sent receipt=present
history unavailable (EntryNotFound), not a missing key (KeyNotFound)
```

A well-formed but unstored tip fails when opening the historical transaction
(`BackendError::EntryNotFound`). An absent receipt in an available view fails
when looking up its key (`StoreError::KeyNotFound`). The example does not fall
back to the current view when a bookmarked tip is unavailable.

A bookmark is neither an access grant nor a history log. It names a view; it
does not carry the Entries needed to reconstruct it. The demo deletes the
temporary directory, including the sidecar, when it finishes.
