# Live Inbox

What if the inbox changes faster than you can render it, and then the render
fails? Run this example from the repository root with dependencies cached:

```sh
cargo run --locked --offline -p example-inbox
```

```text
initial=[]
render failed; published=[] checkpoint=S0
recovered=[B] checkpoint matches fresh read
```

Each run uses a temporary SQLite database, a passwordless account and a
plaintext `DocStore` with synthetic messages. The initial `on_write` callback
delivers the empty inbox's Snapshot (S0) and waits at a barrier while the
writer adds A, adds B, then deletes A in separate transactions. A slow callback
can miss intermediate states, so the reader does not count notifications.

The reader opens `new_transaction_at` with the delivered Snapshot and rebuilds
the whole inbox. The first attempt to display B deliberately fails. The reader
only replaces the view and its checkpoint together after rendering succeeds,
so the empty view at S0 remains visible.

The reader drops the registration and subscribes again. Even without another
write, the new registration delivers the current Snapshot. The example checks
both the recovered inbox and its checkpoint against a fresh read. This recovers
current state, not a record of every message that came and went.
