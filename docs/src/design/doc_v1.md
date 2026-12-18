# Doc v1: record-backed documents

**Proposal for review.** Add `docstore:v1` for new application Stores in historical Databases. Keep the current `Doc` and `DocStore` intact. Give each new container a permanent identity, resolve paths when editing, and cache the reachable fields and list positions as separate records. No change to Entry, sync, authentication or Table is required to define the CRDT.

The baseline here includes historical Type attribution on `main` at `84c1ff14bf`. The Doc v1 adapter, commit recovery, resource bounds and compatibility gates below are requirements for review, not guarantees of current releases.

Suppose two people open `profile = {city: "Oslo"}`. One replaces the profile with `{name: "Sam"}`. The other changes the old profile's city. **The result is `{name: "Sam"}` in either order.** The second person edited an object that is no longer in the document. They did not assign `profile`. By contrast, two people editing different fields of the **same** profile keep both edits.

## What to collaborate on

| Scope                                            | Consequence                                                                                                                                                                    |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Maps only                                        | Smallest reducer. Replacing an array to insert one item can erase another writer's insertion.                                                                                  |
| **Maps and collaborative lists, atomic strings** | Independent fields and list insertions survive. Requires stable elements, retained anchors and a list index. Two edits of a title still compete as whole strings.              |
| Add collaborative text                           | Also needs text units, cursor affinity, run storage and editing semantics. Use a dedicated Store such as YDoc for that workload rather than commit Doc to those semantics now. |

Take the distinction between shared objects and their current positions from [Yjs](https://github.com/yjs/yjs/blob/96c96e1fcb1ef6ce866d5264b3f97f7f77b11f64/INTERNALS.md). Use Eidetica's ordered history instead of importing a second replication protocol. The list below is a predecessor tree in the style of RGA, not Yjs wire or conflict compatibility.

## Editing a snapshot

The root is a permanent map scoped to the Database and exact Store name, shared even by independent Store roots. A path is a vector of `Key(text)` or zero-based `Index(n)` steps. Keys are literal UTF-8: `Key("x.old")` is one step; the empty key is valid. No Unicode normalization, numeric key coercion or dotted-path parsing in the core API.

- `lookup(path)` returns a scalar, a container handle or absence. `read_tree(path)` explicitly collects a visible subtree. Missing keys, deleted ancestors and out-of-range positions give absence; malformed steps and traversal through a scalar give a path error. Neither result permits falling back to an older value. An empty path reads the root.
- `set(path, value)` ends at a map key. Assigning a map or list always creates a **fresh** container, even for an equal value. To patch an existing map, address its fields instead. For consecutive map steps, create fresh intermediate maps over missing, deleted or scalar bindings. Never implicitly convert a list, synthesize list elements or replace the root. `delete(path)` removes an existing map binding; deleting a missing binding returns false and emits nothing.
- `insert(list, i, value)` accepts `0..=len`; `remove(list, i)` requires a live element. Invalid edits fail without staging. Edit a contained map or list in place via its path. Replace a list item by removing and inserting, with a new identity. No move, alias, reattachment or mutable scalar slot in a list.
- Handles validate their chain of bindings against the transaction before editing. Track list steps by element ID even when a sibling insertion shifts the index. A displaced handle fails, never retargets a replacement. Copying a visible tree allocates all new identities. There is no inherited `atomic` bit: replacement is an operation, not a property of a returned value.

A path-only barrier would need to identify which reset each descendant had observed, including resets with unseen siblings. Stable identities encode that distinction directly. The cost is real: concurrent creation of a previously absent map creates **two** maps. Only the winning binding's children are visible. Initialize shared containers before forking when both sets of children must survive.

## From an edit to a signed contribution

Before materializing or writing Doc v1, scan the raw subtree vectors of every Entry in the complete verified main closure of the requested cut (the captured main parents for a write). Apply the same check to the proposed Entry before signing. Count nodes by exact name: at most one for the target Store and at most one for `_index` in each Entry. Check before any first-match lookup of those nodes, Type or config attribution, Store frontier or effective height computation, or operation allocation. Check the main closure, not just the selected Store ancestry. Duplicates are invalid even if the nodes are identical or metadata-only. Refuse typed reads and writes, not opaque retention or relay. If the complete verified closure or the raw-node check cannot be proven, report unavailable history, not absence. A warm read may reuse proof only for the exact authorized cut, not infer it from a materialized view.

Required refusal vectors (on cold and warm paths, regardless of fold grouping):

- At ancestor A, the raw vector contains two identical target-Store nodes putting `profile = {city:"Oslo"}`. A descendant replaces `profile` with `{name:"Sam"}`. Refuse both cuts; the replacement does not hide the duplicate.
- At A, the raw vector contains a target-Store insertion into `items` and a second, metadata-only node of the same name. A descendant removes the inserted element using the first node's would-be ordinal. Refuse; neither a missing second payload nor the removal makes the ordinal well-defined.
- At A, two `_index` nodes declare conflicting Types, or both are metadata-only. A is in the main closure but not on a target-Store edge. A later Entry declares `docstore:v1` and writes a valid contribution. Refuse in either vector order. If A's raw vector cannot be obtained or proven instead, report unavailable.

After this check, select the [Store frontier](verification.md#store-parent-frontiers) at the transaction's main parents. Follow explicit Store parents from **all** those tips, including independent roots. Deduplicate by Entry ID. Order by increasing [effective Store height, then Entry ID](height_strategy.md) (CID tuple order, not printed base32), then by increasing zero-based operation ordinal within the Store contribution. Call this triple the operation's rank. Heights increase along Store edges. Arrival order, wall time and the current registry winner are not extra tie-breakers.

An allocation ID is `(Entry ID, ordinal, role)` within this Store. `child` names the fresh map or list created by a value; `element` names the insertion itself. Thus one insertion can allocate both. The transaction uses provisional ordinals. It signs references to **earlier ordinals**, not a prediction of its own CID. Bind them to the actual Entry ID on replay. Prior references carry the creator's CID and ordinal; the operand position determines the role.

### Plaintext grammar

Use the existing [strict structured DAG-CBOR helper](../internal/crdt.md#structured-dag-cbor-persistence) once over this entire Serde value. The notation below specifies arrays and literal text tags, not Rust enum defaults. `bstr32` is a byte string of exactly 32 bytes, `cid` a DAG-CBOR CID link, `i` a `u32`, and `k` text. No per-child codecs or version fields.

```text
contribution = [nonce, [op, ...]]               (nonempty operation array)
nonce        = bstr32
op           = ["put", map, k, value] | ["del", map, k]
             | ["ins", ref, left, value] | ["rm", ref, ref]
map          = "root" | ref
left         = "head" | ref
ref          = ["here", i] | ["prior", cid, i]
value        = ["null"] | ["bool", boolean] | ["int", i64]
             | ["text", text] | ["map"] | ["list"]
```

For each independent logical commit generate a fresh intent nonce per contributing Doc v1 Store with a cryptographically secure random generator. Fail preparation if randomness is unavailable. The nonce distinguishes otherwise identical intents in the signed bytes with overwhelming probability. It is not a separate ordering field, authorization token or deduplication key. Entry ID still determines identity and breaks height ties. Count ordinals only within the operation array.

`ins` and `rm` take a list first; the last `rm` operand is the element to hide. `map` and `list` values allocate empty containers, never links to existing ones. Expand a tree assignment parent first, map children in ascending unsigned UTF-8 byte order, list children left to right, recursively finishing each child before the next. Preserve command order. For example, creating `items = [{ok:true}]` takes three operations (CBOR diagnostic notation; fixed nonce for illustration only):

```text
[
  h'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
  [
    ["put", "root", "items", ["list"]],
    ["ins", ["here", 0], "head", ["map"]],
    ["put", ["here", 1], "ok", ["bool", true]]
  ]
]
```

In Entry `E`, `E:1:element` belongs to `E:0:child`; `E:1:child` is its map. Removing the item later uses `rm(prior(E,0), prior(E,1))`. The Entry retains **all** successful edits, including an overwritten string or a later-deleted item. Do not use staging as a private scratch buffer; abort and start over to discard intermediate values before signing.

Proposed v1 admission limits: 1 MiB of canonical contribution bytes including the nonce and both array headers, 512 bytes per key, 256 KiB per text scalar and 128 nested containers below root. Check depth at allocation through the immutable ownership chain, not by counting list predecessors. Wider transactions still obey enclosing Entry and transport limits. Reject oversized edits atomically, including recursive expansions; never silently split a transaction.

Reject wrong shapes, unknown tags, noncanonical or trailing bytes, wrong kinds, forward/self references and cross-list anchors or removals. A `prior` creator must be in this contribution's **strict Store ancestry**, not merely earlier in the total order or visible through main links. Check against a birth index and the actual parent graph, not the joined visible document. A well-typed operation targeting a detached container is inert for visibility; a repeated removal is harmless. Accept a known deleted anchor. These rules make validation independent of concurrent displacements. A missing parent is unavailable history, not an empty map. No partial fold on error.

Test a single, otherwise well-formed contribution that inserts into L using a predecessor from another list. Later replace L's binding or remove the invalid insertion by ID. Both suffixes must still fail on the bad ancestor, cold and warm (including a plausible cached tree), under every grouping. Validate before discarding hidden state.

### Commit preparation and recovery

Today's `commit` returns the CID after writing. The service can store and promote an Entry before the reply arrives. Doc v1 requires a new prepare-and-recover path. Before calling prepare, the caller durably records an intent key for the logical commit. Scope it to the stable authorized caller and Database, not to a session. The key is not the signed nonce, is not itself authorization and does not go in the Entry.

Freeze and validate the transaction. The journal then atomically looks up or reserves the scoped key **before signing**. Bind the reservation to the complete frozen request: main and Store parents, all staged changes and metadata, signer, and signing and protection parameters. Compare against a binding that does not expose protected content. Refuse conflicting reuse; never overwrite the binding or rebase the request. Only the reservation winner may prepare. Matching concurrent callers see pending or reuse the existing ticket or outcome; they do not sign independently. Fence the preparer with a journal-owned generation checked when making the ticket submittable. A stale preparer cannot publish a ticket or submit its bytes. After restart the authorized caller can look up the scoped key directly without reconstructing the transaction.

The winner builds and signs the full Entry once. **Before submission or local write**, the journal must durably attach a ticket with the CID and exact signed Entry bytes, not just operations or a nonce. If persistence cannot be confirmed, do not submit. Protect the journal at rest, preserve unlock boundaries and never log its contents. The journal and the caller's terminal outcome must survive process restart even with an ephemeral Entry backend. If that durability cannot be provided, refuse this commit path rather than promise recovery from memory.

Proposed recovery-journal ceilings: at most 64 tickets and 128 MiB per owner, and 256 tickets and 512 MiB in aggregate per journal, with tighter storage limits allowed. An owner is a stable authenticated quota principal, not a session, transaction or Database; in-process callers without separate principals share a local owner. The journal authority enforces both limits across concurrent writers and restarts, including pending reservations. Charge one slot and a checked upper bound on the stored bytes (signed Entry, ticket metadata and protection overhead) before signing. Before any submit, require the durable ticket to fit its reservation and both budgets. Insufficient capacity is retryable backpressure on new intents, not permission to evict an unresolved ticket. Checking or resubmitting an existing ticket uses its original reservation, even at capacity.

- **Acknowledged verified:** the authorized commit path confirms this exact Entry was accepted as `Verified`. This is not a durable backend checkpoint and does not promise the Entry will survive loss of an ephemeral backend.
- **Proven rejection:** no attempt could have reached storage, or authoritative evidence rules out acceptance of this Entry including any outstanding attempt. Rejection of one retry is insufficient.
- **Unknown:** neither is proven. For example, storage or promotion can complete before an acknowledgement is lost. A timeout, a missing response, or an Entry merely present as `Unverified` does not settle the outcome.

Under current authorization, reconcile by exact CID and signed bytes and consult the authoritative verification status in that Database. A raw hit, a matching visible value or local absence is not enough. If still unknown, resubmit only those bytes through an authorized idempotent path that preserves existing verification and deduplicates by CID, or leave the outcome unknown. Never rebuild, rebase, regenerate the nonce or re-sign a retry, including after restart. Cache invalidation neither settles nor retries a commit. A crash before ticket persistence can settle as rejection only after recovery establishes that no ticket became submittable and atomically fences the abandoned preparation. Neither a timeout nor restart frees capacity on its own.

Keep tickets and outcomes recoverable until the caller durably records the terminal outcome and the journal durably retires the reservation. After retirement, the caller uses its recorded outcome; the journal refuses to prepare the retired key again. Bound this refusal state: each journal-issued key is bound to its scope and carries a fixed, authenticated deadline for **first admission** that a caller cannot extend. On retirement, retain a refusal marker, charged to the same byte budgets with space reserved at admission, until the journal can durably rule out first admission of that key. Then discard the marker; an expired key without a live record is refused, not treated as new. Admission must not reopen after restart or clock rollback. Expiry never removes a pending reservation, ticket or unretired outcome. Retirement releases the ticket slot and all bytes except any remaining refusal marker.

Given the same main and Store parents and signer, with timestamps disabled, two independent commits inserting `"x"` at the head of the same empty list have different nonces and Entry IDs. Both elements survive the join: `["x", "x"]`. If instead the first commit is promoted and its reply is lost, recovery after a crash uses its ticket to check or resubmit that same Entry. The list contains just one `"x"`; repeated delivery of one Entry does not create another element. Also drop the connection between storage and promotion: the ticket stays pending until verification settles. This is not exactly-once delivery of callbacks.

Same-intent vector: race two prepares with the same key and request, holding the winner before it persists the ticket. Only one reservation and signer may proceed. Reject the same key with a different request. Restart with only the reservation durable: a matching caller sees pending or proven rejection after fencing, and the old preparer cannot make bytes submittable. Repeat with the ticket durable and the outcome unknown: both callers recover the same CID and bytes, producing just one `"x"` after retries. After retirement, refuse a fresh prepare under that key both before and after marker reclamation; a second independent key still produces a second `"x"`. Exercise journal recovery with an ephemeral Entry backend too, without treating a recorded acknowledgement as proof that its Entry is still present.

Crash/exhaustion vector: with small fixture budgets, fill the per-owner ticket count with unknown outcomes, then use another owner to fill the aggregate byte budget without reaching the aggregate count. Crash after reservation but before signing in one run, and after submission but before acknowledgement in another. On restart, try new commits from the same accounts in new sessions and from a third owner. With each relevant budget exhausted, reject the new intent before signing or writing and keep existing tickets recoverable. Reconcile one submitted ticket while full; crash again before its outcome is durable and confirm capacity is still charged. Then durably settle and retire that ticket and confirm a fitting new intent can use the freed capacity. Repeat with sizes and counts exchanged to exercise the other two ceilings.

## Ordered reduction

Decode, validate in causal context and bind identities and ranks **before** grouping. Summarize any contiguous interval with four finite collections:

| Component | Contents                                                            | Earlier then later                                            |
| --------- | ------------------------------------------------------------------- | ------------------------------------------------------------- |
| Births    | Child ID → kind and immutable owner slot (map/key or list/element)  | Union                                                         |
| Fields    | (Map ID, key) → scalar, child ID or delete                          | Later entry for that slot overrides earlier, including delete |
| Inserts   | (List ID, element ID) → predecessor, birth rank, scalar or child ID | Union                                                         |
| Removals  | Set of (list ID, element ID)                                        | Union                                                         |

Births and inserts are immutable facts with unique creators. Conflicting facts for one ID are invalid input. Empty collections form a two-sided identity. At each field slot either there is no assignment or the rightmost assignment in the concatenation wins, independent of parentheses. Each other component is associative by union. The product is therefore associative on admitted intervals, including a suffix that references a birth outside itself. This is the [ordered CRDT law](../internal/crdt.md), not permission to permute intervals or append overlapping branch summaries. Fold a diamond's shared ancestor once. Reuse a summary only for an exact prefix; a new tip can interleave earlier operations.

Start rendering at root. Follow winning child bindings and visible list elements only. There can be no cycle: each child has one allocating owner older than the child, and no operation installs an existing child elsewhere. Keep tombstones, displaced births, hidden fields and deleted elements in the reducer. A visible export is neither a summary nor a continuation point. No history pruning or causal-stability assumption in v1. Reclaiming a derived generation is always safe; deleting content is not secure erasure.

### Ordering a list

Insert at position zero after the virtual `head`; otherwise name the preceding **visible element** in the writer's view. Keep every insertion under its recorded predecessor. Visit from `head` in preorder, visiting siblings by **decreasing birth rank**. Skip the output of removed nodes, not their descendants. Use an explicit stack: appending a million elements creates a million-deep predecessor chain even in a flat document.

A new local insertion is newer than all observed children of its predecessor, so it appears immediately after that predecessor, ahead of the old successor. A concurrent insertion uses the same rule at the join. Unlike rational positions with a tie-breaker, this still defines how to insert **between** two former ties. It does not promise that two independently edited runs never interleave.

Start with `a → b` (each arrow here means “inserted after”). At equal Store height, `X < Y` by ID. X inserts `x` after `a`, then `z` after `x`. Y inserts `y` after `a`. Children of `a` are `y,x,b`; output is `[a,y,x,z,b]`. A later insertion of `q` at index 2 anchors at `y`, giving `[a,y,q,x,z,b]`. In a separate fork from `[a,b]`, delete `a` on one side and insert `x` after `a` on the other: result `[x,b]`, even if the delete folds first. An edit inside a removed element stays hidden. Inserting at index 1 after that join names `x`, not the old occupant of index 1.

### Map and batching vectors

Let `R.profile → P`, `P.city = "Oslo"`. X precedes Y in fold order unless stated otherwise.

| X                                            | Y                                 | Visible `profile` at join                     |
| -------------------------------------------- | --------------------------------- | --------------------------------------------- |
| `P.city = "Lima"`                            | `P.city = "Rome"`                 | `{city:"Rome"}`                               |
| `P.city = "Lima"`                            | `P.zip = 7`                       | `{city:"Lima", zip:7}`                        |
| Replace with fresh Q containing `name:"Sam"` | `P.city = "Rome"`                 | `{name:"Sam"}` in either order                |
| Delete `R.profile`                           | `P.city = "Rome"`                 | Absent in either order                        |
| Delete `R.profile`                           | Assign fresh Q containing `zip:7` | `{zip:7}`; reverse the order and it is absent |

After observing deletion, `set([profile,city], "Bern")` creates a fresh map, never P. Merging a late `P.zip = 9` leaves `{city:"Bern"}`. Assigning two fresh maps to the same key likewise selects the later map wholesale. The intervening deletion cannot return old fields: the only way to bind a map is to allocate one.

For a transaction regression, seed `x → A = {old:1, other:3}`, a separate literal key `"x.old" = 8` and `keep = 4`. Compare each prefix through point and whole reads:

1. `delete([x])` makes `x` and the nested `old` absent. Alternatively `set([x], "tmp")` shows the string and makes traversal to `old` a path error. Neither can return `1`.
2. `set([x,new], 2)` emits `put(root,x,map)` allocating B and `put(B,new,2)`. In both cases `x` is **exactly** `{new:2}`. Both siblings outside `x` survive. A subsequent `set([x,next], 5)` adds only `next`.
3. Split at the first command and commit twice with no intervening writer: same visible result, different IDs. Omit the first command instead: the write targets A and `x` contains `old`, `other` and `new`. A failed delete of a missing sibling changes nothing.

A regrouping trap: summarize just `put(B,new,2)` without its prefix. Rendering from root would give `{}` and lose `new`. Combining the field fact with B's birth works in either grouping. Likewise, dropping a removed list anchor before folding the concurrent insertion above loses `x` or changes its position.

## Three representations, one read boundary

Entries contain the ordered edits. A reducer summary can continue an ordered fold. A **Derived** record set answers reads at one fixed snapshot and cannot continue the fold. Build it from the reachable tree only. Do not infer new Entry deltas from record differences: moving one list index can change every subsequent record without changing those elements.

The existing [Store-state backend](../internal/store_state.md) provides point reads, range scans, private staging and atomic publication. The current `RecordProjection<Doc>` path is insufficient: projection lacks the creator Entry context, the transaction converts staged records back through Table's encoder, and history fallback reads Doc text. Start with a separate `Transaction::doc_v1(name)` handle rather than force the current `Store::Data` to represent both unbound edits and state. Give its adapter explicit `decode(entry, context)`, `compose`, `render_records` and `encode(staged_ops)` boundaries. Keep the CRDT law on bound summaries, not on concatenated unbound `here` references. Do not route through the generic same-type `get_full_state` fold or change Table's projection hooks to pretend records are reversible.

### Plain record layout

Proposed descriptor `eidetica/doc/visible`, version `1`. Use the existing Derived namespace fields and a domain-separated source digest over the complete Store snapshot and the verified main/registry cut (including metadata-only changes). Frame the two canonical snapshot digests in that order under `eidetica/doc/visible/1` using BLAKE3-256. Keep Database, literal Store name, descriptor and authorized scope distinct. Overkeying on the full main cut can cause misses on unrelated writes; measure that cost before narrowing it.

Let `C` be `00` for root, otherwise `01 ++ u16be(cid_length) ++ cid_bytes ++ u32be(ordinal)` for a child. `++` concatenates bytes. Tags below are single hex bytes. Record values are canonical DAG-CBOR arrays. A slot is a scalar from the grammar or `["map", cid, i]` / `["list", cid, i]` naming a child.

| Key bytes                         | Record value                                  |
| --------------------------------- | --------------------------------------------- |
| `10 ++ C ++ raw_key_utf8`         | Field slot; no row for a deleted binding      |
| `20 ++ C ++ u64be(visible_index)` | `[element_cid, ordinal, slot]`                |
| `30 ++ C`                         | `[visible_length]` for a list, including zero |

A parent slot distinguishes an empty map from absence. Index arithmetic is checked. A list index is a disposable lookup key, **never** an operation target. No reverse or ancestor index. A warm `profile.city` reads `10/root/profile`, then `10/P/city`, and stops at a missing or incompatible ancestor. `items[3].ok` takes one field, one rank and one field lookup; the list header is for length and edit bounds. A missing expected rank inside a known length is corruption. For a scalar lookup of depth `d`, issue at most `d` data gets. If no length was requested, an absent rank means out of range. Count validation and view resolution separately.

To enumerate immediate children, scan `[prefix, successor(prefix))` for tag plus C, using the shortest upper bound obtained by incrementing the last non-`ff` byte and dropping the suffix. Map order is unsigned UTF-8 byte order, **not** DAG-CBOR map order; list order is numeric. Return shallow slots. `read_tree` follows child slots iteratively, scanning one container at a time; a subtree need not be one contiguous range. Full reconstruction starts at root and costs all reachable records plus per-container scan overhead.

### One transaction view

All handles share one ordered operation buffer per Store. Pin the verified main and Store cuts and capture a transaction-wide revision covering **all** staged changes (including `_index` through other handles), access scope and unlock epoch. Resolve against that base plus the captured overlay. Check permission and interpretation at entry and recheck access and revision atomically with returning a result, advancing a cursor or installing a command and its overlay. A change, even one subsequently undone, invalidates the attempt. Discard partial work and require a fresh call; never switch interpretations mid-read. Lock or access loss revokes protected views and outstanding work. Apply this rule to point reads, walks, handle validation and every retry.

Freeze staging across Stores before commit validation. A failed command stages nothing; abort discards staged edits. An uncertain submission is **not** an abort.

- Overlay map slots by `(container,key)` including explicit deletes. Merge sorted staged and base ranges, suppressing shadowed rows. A fresh container starts empty. Resolve every ancestor through this overlay; never retry a missing descendant against the pre-edit path.
- On the first structural edit of a list, collect that list's shallow visible vector, including IDs. Splice locally and page that vector until commit. This costs linear space and potentially linear work per edit. It works because new local children sort first and removal hides exactly one visible node. Keep the actual predecessor operations for replay. Editing a map inside an item need not copy the list.
- Sign only after checking the frozen operations, parents and final declaration together. Revalidate references against the consumed history, not just a cached position. Refuse parent changes rather than rebasing a numeric path. For the same parents, replacing provisional IDs with the signed ones preserves local order because the new Entry follows every parent.

### Packing a page

Accept positive limits up to 4,096 rows and 4 MiB per page. Charge the exact canonical DAG-CBOR size of `[rows, continuation]` after overlay, including array headers. Rows are `[key_or_index, slot]` with text keys or unsigned indices; use `[kind, "here", i]` for provisional child slots. The continuation is `null` or a 32-byte string (CBOR major type 2). This is page accounting, not a persisted format.

1. Reject a byte budget below 3 even for an empty walk: `[[], null]` costs 3. Otherwise collect the longest prefix fitting with `null` and within the row cap, keeping cumulative sizes. Stop at the first overflow or the row cap and establish whether another **visible** row exists. A filtered batch is not end of input.
2. If exhausted, return that terminal page. Otherwise take the longest **positive** prefix fitting with the token instead of `null`, recalculating the rows header when backing up. If none fits, return `RecordTooLarge` without advancing. Larger limits may be needed for progress.
3. Resume strictly after the **last emitted** key or rank. Discard extra rows; never advance past a prefetched key. Concatenated successful pages must equal a full walk, including after history fallback.

For `[["a",["null"]],["b",["null"]]]`, each row costs 9. At row cap 2, 21 bytes returns both; 20 fails. At cap 1, 44 fails and 45 returns `a` with a token; `b` alone ends in 12 bytes. Reserving a token before checking for the terminal page would reject the 21-byte case. For 24 such one-byte keys, the rows header grows by one byte: a 220-byte budget returns all 24, but 219 returns 20 with a token.

Use random, opaque, **single-use** tokens. Keep at most 64 live walks and 64 KiB of cursor state per transaction, charged before allocation. Store only the last key or rank and fixed-size bindings to the transaction view, literal Store, layout, container and order; never pin a generation or retain prefetched rows. On success replace the input token atomically or release it at end. Concurrent reuse has one winner. Reject stale, foreign or mismatched tokens; fail exhaustion without advancing an existing walk. Release on explicit close, revision change, lock, transaction end or five minutes idle (sweep before admission). Test abandoned walks, duplicate resumes, exhaustion and reuse of capacity. A lost page response may require restarting the walk.

### Bounding the fetch

Page bytes do not bound storage work. InMemory currently filters from the start, and both it and SQL can materialize `limit + 1` records. For v1 require a seek to the range lower bound or exclusive continuation on **every** batch, including overlay skips. Use an ordered range iterator or an indexed keyset query; check query plans. Restarting from zero in fixed batches can turn a linear walk into quadratic work.

Limit each fetch to 16 records and 1 MiB of raw key/value bytes, including lookahead, and enforce the service's 4 MiB record-page and 64 MiB frame limits separately. Reserve from checked lengths or conservative encoded upper bounds **before** copying values, allocating result buffers or serializing (JSON arrays can expand bytes). Use a bounded length probe then fetch the admitted keys in the same immutable view if necessary. No free extra row: use a separate bounded probe or batch. Split batches before overflow; fail explicitly if one record cannot be fetched. Trimming a materialized result does not qualify. Until a backend supports these bounds use the in-process ordered projection instead.

Instrument rows examined, materialized and returned separately, including probes, shadowed rows, refetches and wire bytes. Test 16 versus 17 small records, four 256 KiB text values plus framing (cannot fit one raw batch), and a long deleted prefix. For a fixed-size page walk over increasing widths, require no repeated scan of earlier prefixes; report seek costs and total work, not just response size. One page may still examine many hidden rows.

### Cold and warm reads

On a cold read validate and fold the whole captured history and render the index. A new snapshot can require a complete rebuild even for a one-field change. Do not patch an old generation. Budget history, ancestry checks, retained facts, ordering, record map and overlays separately from fetch and staging limits. These can grow with the entire history; exceeding the configured working-memory budget fails the operation, never truncates history.

**Trust the builder, not the login.** Reuse transaction-local records built directly from validated history. To reuse a published generation require live access and locally retained evidence linking a complete validated build to this exact authorized cut, layout and immutable generation. Only the validating adapter can record that evidence, after confirming publication of its own build. Scope it to the open session, bound the evidence cache and treat eviction as loss of proof. A same-target winner, same-login upload or reconnect does not confer it. Without that evidence, replay into transaction-local records before answering **or resolving edits**. If the backend cannot distinguish generations or attest which build won, use only that local result. Assume storage faithfully returns an identified generation; this is not a proof against malicious storage. Checked State must not trust uploads. Keep whole-Doc State and `GetStoreState` unsupported for v1.

For example, inject a same-login generation with `[b,a]` for a verified `[a,b]` and reconnect. Both IDs are valid. `remove(0)` must still remove `a` or fail before staging; checking only that `b` exists would sign the wrong edit. Exercise swapped child bindings too.

Reuse [cache refusal and stale-view rules](../internal/cache.md). Disabled or unsupported retention and confirmed budget refusal use the in-memory projection. On generation invalidation discard partial results and retry resolution once from the input cursor, then rebuild at the original cut. Neither path bypasses provenance or transaction revision checks. Race a page and a rebuild with another handle staging an incompatible `_index` patch or locking the wrapper: no old result, cursor advance or edit may escape after invalidation. Propagate proof, decode, storage, decryption and uncertain publication errors.

A service client can fetch opaque Entries and build plain records in its own authorized scope, never another login's. A warm path can take one dependent RPC per step plus view and authority work. A cold path pays for history download and possibly a full upload. Today's `GetStoreEntries` can return a whole history in one response. For large cuts walk verified parents by ID with deduplication and checked membership rather than require a single oversized response; refuse if even one Entry cannot be transported. Count those round trips. Record paging does not solve history transport.

### Private build lifetime

For optional retention stage bounded chunks privately and publish atomically. Require the storage owner to enforce the [client staging limits](../internal/cache.md) for v1 **also for local builds**: at most 8 builds and 64 MiB per principal, 64 builds and 256 MiB in aggregate. Count all local builders together as one principal. Reserve slots before starting and charge key, value and 32 bytes per mutation before accepting each chunk, without refunds for rewrites. Respect tighter backend limits. Neither ordinary Derived clear nor a per-login upload quota suffices for local Staging.

Keep cancelled and uncertain builds charged until publication or actual reclamation. On error, cancellation, disconnect or lost publication race, abort unpublished work via owner-managed cleanup independent of the requesting future. Give builds a renewable five-minute idle lease; fence expired writers and reap abandoned staging on expiry and before admission, including recovery after restart. Serialize cleanup with publication so it cannot delete the winner. If this is unavailable, skip staging. Test cancellation after each chunk more than 64 times without restarting InMemory or the service: counters never exceed limits, return to baseline after cleanup, no partial view resolves and a subsequent build can publish.

### Protected reads

**For password protection, keep the index local to the unlocked transaction in v1.** Decrypt authorized history on the client, use the same ordered records in memory and discard them on lock or close. No persistent plaintext, Doc-specific server descriptor, exported cursor or field-key queries. A fresh transaction pays cold history cost again, even on the same daemon. Enforce a client memory budget and fail explicitly if exceeded. Do not fall back to plaintext service storage.

[Encrypted Table](../internal/encryption.md) hashes each physical key. That supports a point lookup but destroys container prefix scans and logical order. Exposing a container prefix would disclose grouping, size and edit locality; encrypted directory pages would add indirection and access-pattern leakage. Neither is required for the first version. Existing ciphertext lengths, timing, Store names and DAG shape remain observable. Keep inner Type, config and errors inside the unlock boundary; preserve wrapper padding and redaction. No secure erasure claim.

## Type attribution and rollout

### Reuse historical Type attribution

Eidetica's `StructuredStore` and `Transaction::inspect_contribution` already use historical Type attribution. Resolve the literal `_index[name].type` separately for each contribution from verified **main** ancestry including its own declaration. Compare causal maxima, not Store order or the merged registry row. Identical surviving Types agree; disagreement, a surviving removal or malformed declaration gives no Type. An ordinary config or settings patch does not declare; an atomic row replacement without a Type can remove one. An explicit declaration can settle future writes, not change past attribution. Incomplete history is unavailable, not absence.

Doc v1 adds the following checks. They are not implied by Entry verification, the whole-state structured reader or native writer checkpoints:

- Require `docstore:v1` and an explicitly present, non-atomic config Doc with **zero raw children** both at the requested cut (including staged metadata) and for **every** consumed payload. Inspect every surviving config structurally before defaulting: the structured grammar callback can receive an empty Doc for an absent config. Do not use `Doc::is_empty`, `len` or visible iteration; they omit deleted children. Reject a zero-child atomic Doc and a tombstone-only Doc, as well as absence, text `"{}"`, other nonempty or malformed config. Type alone selects the decoder. Metadata-only nodes carry no edits; present empty bytes are invalid.
- For `encrypted:password:v0` apply the same rule to the inner registration after authorized unlock at each historical cut, including same-Entry changes. Do not substitute current metadata for unavailable historical metadata. Refuse locked, ambiguous, invalid or mixed views for typed materialization and writing, not opaque retention or relay.
- Check every participating writer against the actual parents and final staged declaration, regardless of API order. Extend the existing transaction checks to the new adapter; a raw signed Entry need not have passed through them. An offline v0 contribution stays v0 when a sibling declares and writes v1. Refuse their combined Doc view even if a later declaration uniquely says v1. Copy from a readable pre-conflict cut instead.

Config vectors: with an otherwise valid registration and payload, accept an explicit non-atomic zero-child Doc. Substitute absence, `"{}"` text, an atomic zero-child Doc or a non-atomic Doc with one raw `Deleted` child and refuse each case. Run the same vectors for plain registration and authorized unlocked inner registration, at the requested cut and at a consumed payload's historical cut. A later valid config cannot make an earlier invalid payload readable; an incompatible staged config must block writing before signing.

### Legacy evidence and names

`Registry::set_subtree_settings` now checks for conflicting Types and stages only settings. **Read the signed delta, not the presumed API call.** Older binaries copied `type` and `config` into the settings update. Such bytes are indistinguishable from a declaration and count as one, even if that hides a previous conflict. No heuristic can recover the writer's intention.

Pin an old-binary fixture: from v0, fork a v1 declaration and a settings update on the v0 branch. The old full row gives competing v0 and v1 declarations at the join; the new settings patch leaves only v1. At the conflict the new settings API refuses; an old binary copying the merged v0 winner **after** the join would declare v0 anew. Check attribution separately from readability: none of this converts an existing v0 payload to v1.

Reserve a fresh, nonempty, single-segment application name (no dots or reserved prefix) **and its dotted descendants** for each v1 Store. This is stricter than structured literal naming. Before creation require a complete verified cut with no previous use, even a removed row. On reads and writes inspect historical and staged registry deltas and raw Store names for overlaps, including legacy paths after dropping empty segments. Reject dotted aliases, nested registrations or row shapes inconsistent with `type`, Store config and subtree settings. Enforce the reservation in both directions: no literal or path writer may occupy `notes.*` alongside v1 `notes`. A metadata-only legacy `set_entry("notes.config", …)` can put a registration inside `notes`' config with no dotted top-level key. Refuse that history even after a clean replacement; test both creation orders and a literal dotted sibling. If the namespace cannot be shown clean or old clients cannot be excluded, do not enable v1 there.

### Why a new Store rather than a new `Doc::decode`

The current `docstore:v0` uses structural JSON and a [whole-state record](../internal/store_state.md). `DocStore::get` can fall through a staged miss to the complete historical Doc. Other consumers rely on that value type independently of DocStore registration:

- `table:v0` uses Doc deltas containing JSON row text, including through PasswordStore. Its row descriptor is a cache format, not its Type. YDoc's update bytes are separate.
- `SettingsStore` constructs DocStore directly. Genesis, historical settings, auth and delegation use Doc, including atomic replacements. Bootstrap approval reads settings JSON directly. Registry writes `_index` as Doc; EntryBuilder also decodes it directly as JSON.
- PasswordStore's protected config, bootstrap metadata, settings APIs, `ComputedDoc` (`eidetica/doc:v0`) and daemon responses depend on Doc's Serde shape. A Codec change alone cannot migrate them.

Leave these formats and legacy signatures alone. Do not reinterpret v0's atomic flag, repair its reducer here, auto-upgrade a name or depend on a Table redesign.

**Ship readers first.** Require supported readers, writers and rollback builds to interpret or refuse affected histories correctly, including legacy, delegated, raw and service access paths. Exclude incompatible clients from interpreting or writing those Databases, or keep v1 disabled. Opaque relay alone is safe. Reverting software does not undo signed writes.

For affected histories already labelled `Verified` under older rules, require the documented [offline trust reset and dependency-first re-verification](verification.md#explicit-trust-reset-on-verification-rule-upgrades) before Doc v1 typed use or visible import. Stop all backend users and back up before the reset; then re-verify dependencies before dependents, inspect unresolved and rejected branches, and acquire fresh authorized cuts. Require local upgrade evidence of the reset and successful current-rule verification of the complete histories needed by those cuts. Refuse if that evidence is missing or cannot be tied to the current backend and selected cuts, including after restoring old verification state. A `Verified` label alone, a cache clear, a closure repair or a format upgrade proves neither step. This is a documented operator procedure, not an automatic reset. Test an older-labelled cut with no reset evidence, an incomplete re-verification, and a fully re-verified valid cut: only the last can proceed.

Rollback fixture: race a valid v0 declaration and payload against a **metadata-only** v1 declaration; order them so the merged registry shows v0. An older checked State reader dispatching on that winner can return a perfectly decodable v0 Doc. Require conflict refusal even on a warm v0 cache hit. A rollback binary returning that value fails the compatibility gate; testing only unknown payload bytes misses it.

Offer only an explicit **visible copy** into a fresh v1 Store. Pin the authorized source main and Store cuts. Before staging anything, require unambiguous historical `docstore:v0` attribution at the pinned source cut and separately at every consumed payload's own historical main cut, including same-Entry declarations. For password-protected history require `encrypted:password:v0` and prove the inner `docstore:v0` registration under authorized unlock at each applicable cut. Reject missing, ambiguous, other or mixed Types, and mixed plain/protected source history. Do not substitute the latest registration or infer Type from decode success: a `table:v0` delta can decode as a Doc.

Reconstruct the source using v0 fold semantics from validated history at those cuts. Bypass unproven caches throughout: neither a top-level cache hit nor a cached merge base, recursive ancestor or metadata result can supply unvalidated state. Refuse if the cut, history validation, decryption or reconstruction cannot be established. Preserve literal keys, scalar types and visible list order. Allocate new identities; omit tombstones, atomic metadata and history. Refuse an unrepresentable or oversized single contribution without partial import.

A protected source requires a password-protected v1 destination with inner `docstore:v1`. Reject a plain destination before staging or writing, even if the caller can unlock the source. There is no downgrade option. Keep the reconstructed tree and comparison inside the authorized client unlock boundaries. Encrypt the destination's payload and inner registration before signing; journals, projections and errors must not expose protected plaintext or inner metadata. If unlock or authorization is lost, stop the import or switch attempt; settle any already submitted Entry by the recovery rules, not by issuing a new import.

After commit, independently reconstruct the destination from validated history at the authorized cut containing the exact committed import, without using staged state or unproven projections. For a protected import, verify the committed wrapper and inner Type at the import Entry and destination cut, and confirm the payload is readable only through the authorized protected path. Compare its visible tree to the v0 history reconstruction before switching callers; equality alone proves neither Type nor protection. Refuse the switch on any failure or mismatch. Old offline edits do not follow the copy; retain the source for history. There is no automatic reverse conversion.

Import fixture: pin a v0 cut whose history yields `profile.city = "Oslo"`. Supply a wrong but decodable v0 cache giving `"Rome"`, first for the source snapshot and then for a merge base or recursive ancestor feeding that snapshot. In each case the imported value must be `"Oslo"`, or the import must refuse if history is unavailable. As a negative control, a destination whose committed history yields `"Rome"` must not pass the switch gate even when its cached projection says `"Oslo"`.

Type and protection fixtures: refuse a decodable Table-as-Doc source, missing or conflicting declarations, and a mixed history in which a later v0 declaration would otherwise hide a non-v0 payload. Test both the pinned cut and older consumed payload cuts, including invalid unlocked inner Types behind a valid public wrapper. All must fail before staging. Given a valid protected v0 source, refuse a plain destination with no destination staging or writes. Import successfully into a fresh protected v1 destination, reopen it locked and confirm typed reads are refused and no plaintext projection exists, then unlock and compare independently replayed visible trees. A plain committed destination with the same tree must still fail the protected switch gate.

## Evidence required before release

1. **Reducer and codec, no writers.** Pin canonical bytes and IDs, including same-Entry allocation, malformed references, noncanonical encodings and numeric limits. Generate small valid Store DAGs with diamonds, disjoint roots, independent heights and equal-height CID tie-breaks. Compare an independent ordered interpreter to every binary grouping of short bound streams, including empty chunks, then apply a distinguishing suffix. Shuffle ingestion, duplicate deliveries and withhold a parent. Check full summaries as well as visible results. Negative controls: prune a hidden anchor, re-resolve a stale path, sort printed IDs or concatenate overlapping branches.
2. **Read-only projection.** Compare every point, subtree and paginated walk to the interpreter at intermediate and joined cuts. Include empty and dotted keys, UTF-8, prefix neighbors, deep chains, deleted anchors, exact byte boundaries and oversized first records. Exercise private build failures, competing publishers, clear during a page, disabled retention and rebuild. Check incompatible Type, metadata-only changes and session isolation on warm hits.
3. **Transaction and reader gate.** On disposable databases run the batching and list vectors through each command prefix, cloned handles, abort, freeze races, commit, cold replay, warm reads and clear/rebuild. Assert the expected trees, not just agreement between readers. Repeat with same-Entry registration, unsupported writers, service clients and unlocked wrappers; verify locked refusal and no leaked index. Exercise the config, commit-loss, recovery exhaustion, trust reset, rollback and visible import fixtures above. Verify unchanged v0 behavior for unrelated settings, auth, bootstrap and Table data. Only then enable opt-in writes and visible import.
4. **Measure and document.** Compare identical visible fixtures and query traces with v0 `get` and whole reads. Vary unrelated fields (100, 1,000, 10,000), depth (1, 4, 16), list length, tombstone fraction, history length and fork width independently. Hold target size fixed. Report cold after clear, warm same cut, fresh transaction, one new tip, staged edits, subtree, full walk and no retention separately. Run InMemory, SQLite, PostgreSQL and service, plain and protected. Record versions, seeds, cache limits, repetitions, median and p95 latency, peak memory, Entry loads, record gets/scans, bytes decoded, staged and transferred, and RPCs, separating authorization from data.

The point-read acceptance test is structural: on a warm validated plain view, reading `profile.city` takes two data gets, no scan, no history fold and no unrelated payload as sibling count grows. Demonstrate fewer decoded data bytes than v0 on the wide fixture. Verify the analogous in-transaction local lookup for protected data and report reopen cost separately. Publish cold-build, list-edit and full-read regressions alongside gains. These are targets, not measurements. Require the full Nix matrix, migration guide and compatibility results before release.
