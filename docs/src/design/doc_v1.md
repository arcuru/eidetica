# Doc v1: record-backed documents

**Proposal for review.** Add `docstore:v1` for new application Stores in historical Databases. Keep the current `Doc` and `DocStore` intact. Give each new container a permanent identity, resolve paths when editing, and cache the reachable fields and list positions as separate records. No change to Entry, sync, authentication or Table is required to define the CRDT.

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

Select the [Store frontier](verification.md#store-parent-frontiers) at the transaction's main parents. Follow explicit Store parents from **all** those tips, including independent roots. Deduplicate by Entry ID. Order by increasing [effective Store height, then Entry ID](height_strategy.md) (CID tuple order, not printed base32), then by increasing zero-based operation ordinal within the Store contribution. Call this triple the operation's rank. Heights increase along Store edges. Arrival order, wall time and the current registry winner are not extra tie-breakers.

An allocation ID is `(Entry ID, ordinal, role)` within this Store. `child` names the fresh map or list created by a value; `element` names the insertion itself. Thus one insertion can allocate both. The transaction uses provisional ordinals. It signs references to **earlier ordinals**, not a prediction of its own CID. Bind them to the actual Entry ID on replay. Prior references carry the creator's CID and ordinal; the operand position determines the role.

### Plaintext grammar

Use the existing [strict structured DAG-CBOR helper](../internal/crdt.md#structured-dag-cbor-persistence) once over this entire Serde value. The notation below specifies arrays and literal text tags, not Rust enum defaults. `cid` is a DAG-CBOR CID link, `i` a `u32`, `k` text. No per-child codecs or version fields.

```text
contribution = [op, ...]                         (nonempty)
op           = ["put", map, k, value] | ["del", map, k]
             | ["ins", ref, left, value] | ["rm", ref, ref]
map          = "root" | ref
left         = "head" | ref
ref          = ["here", i] | ["prior", cid, i]
value        = ["null"] | ["bool", boolean] | ["int", i64]
             | ["text", text] | ["map"] | ["list"]
```

`ins` and `rm` take a list first; the last `rm` operand is the element to hide. `map` and `list` values allocate empty containers, never links to existing ones. Expand a tree assignment parent first, map children in ascending unsigned UTF-8 byte order, list children left to right, recursively finishing each child before the next. Preserve command order. For example, creating `items = [{ok:true}]` takes three operations:

```json
[
  ["put", "root", "items", ["list"]],
  ["ins", ["here", 0], "head", ["map"]],
  ["put", ["here", 1], "ok", ["bool", true]]
]
```

In Entry `E`, `E:1:element` belongs to `E:0:child`; `E:1:child` is its map. Removing the item later uses `rm(prior(E,0), prior(E,1))`. The Entry retains **all** successful edits, including an overwritten string or a later-deleted item. Do not use staging as a private scratch buffer; abort and start over to discard intermediate values before signing.

Proposed v1 admission limits: 1 MiB of canonical contribution bytes, 512 bytes per key, 256 KiB per text scalar and 128 nested containers below root. Check depth at allocation through the immutable ownership chain, not by counting list predecessors. Wider transactions still obey enclosing Entry and transport limits. Reject oversized edits atomically, including recursive expansions; never silently split a transaction.

Reject wrong shapes, unknown tags, noncanonical or trailing bytes, wrong kinds, forward/self references and cross-list anchors or removals. A `prior` creator must be in this contribution's **strict Store ancestry**, not merely earlier in the total order or visible through main links. Check against a birth index and the actual parent graph, not the joined visible document. A well-typed operation targeting a detached container is inert for visibility; a repeated removal is harmless. Accept a known deleted anchor. These rules make validation independent of concurrent displacements. A missing parent is unavailable history, not an empty map. No partial fold on error.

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

### Pages and local changes

Accept positive row and byte limits. Bound both backend requests and the final page after applying local changes. Charge the canonical DAG-CBOR size of `[rows, continuation]` with `[key_or_index, slot]` rows, `null` or a fixed-size 32-byte transaction cursor, and `[kind, "here", i]` for provisional child slots. This is page accounting, not another persisted format. Separately cap transport batches using the actual framed encoding. The service currently requests 4 MiB record pages, with a 64 MiB frame limit. JSON byte arrays can cost much more than the raw bytes. Fetch at most 16 records at once, fewer for small requests: server trimming after a fetch does not bound the fetch's memory. Stop before the next item would overflow, or return `RecordTooLarge` if the first cannot fit. Never signal completion because a batch was filtered out.

A cursor is opaque, transaction-local and exclusive of the **last emitted** key or rank. Bind it to the cut, scope, layout, container, ordering and staging revision. Reject mismatches. Peek for another visible item before issuing a continuation; restart discarded work from the input cursor, not a prefetched key. Pages over the same view and budgets must concatenate to the same rows as a full walk, including on history fallback.

All handles share one ordered operation buffer and revision per transaction and Store. Resolve each command against the captured base plus that buffer. Publish a successful expansion and its overlay together; retry resolution if a concurrent handle changed the revision. Freeze staging across Stores before commit validation. Failure or abort publishes no partial edits.

- Overlay map slots by `(container,key)` including explicit deletes. Merge sorted staged and base ranges, suppressing shadowed rows. A fresh container starts empty. Resolve every ancestor through this overlay; never retry a missing descendant against the pre-edit path.
- On the first structural edit of a list, collect that list's shallow visible vector, including IDs. Splice locally and page that vector until commit. This costs linear space and potentially linear work per edit. It works because new local children sort first and removal hides exactly one visible node. Keep the actual predecessor operations for replay. Editing a map inside an item need not copy the list.
- Sign only after checking the frozen operations, parents and final declaration together. Revalidate references against the consumed history, not just a cached position. Refuse parent changes rather than rebasing a numeric path. For the same parents, replacing provisional IDs with the signed ones preserves local order because the new Entry follows every parent.

### Cold, warm and protected reads

On a cold read, validate and fold the whole captured history, render the index, stage bounded chunks privately and publish atomically. Allow memory for history, birth and ancestry checks, retained facts, ordering and the record map. A new snapshot can require a complete rebuild even for a one-field change. Do not patch an old generation. On a warm read check access and the historical interpretation boundary before resolving a view. Reuse validated context only for the exact authorized cut; a cache hit alone proves neither validity nor permission. Without such evidence replay first.

Reuse [cache refusal and stale-view rules](../internal/cache.md). Disabled or unsupported retention and confirmed budget refusal use the same projection in memory. On invalidation discard the partial read, resolve once more, then rebuild at the original cut. Propagate proof, decode, storage, decryption and uncertain publication errors. Readers assume the backend serves complete records as published; these are not authenticated completeness proofs. Checked State reads must not trust client uploads. Keep the existing whole-Doc State and `GetStoreState` paths explicitly unsupported for v1.

A service client can fetch opaque Entries and build plain records in its own authorized scope, never another login's. A warm path can take one dependent RPC per step plus view and authority work. A cold path pays for history download and possibly a full upload. Today's `GetStoreEntries` can return a whole history in one response. For large cuts walk verified parents by ID with deduplication and checked membership rather than require a single oversized response; refuse if even one Entry cannot be transported. Count those round trips. Record paging does not solve history transport.

**For password protection, keep the index local to the unlocked transaction in v1.** Decrypt authorized history on the client, use the same ordered records in memory and discard them on lock or close. No persistent plaintext, Doc-specific server descriptor, exported cursor or field-key queries. A fresh transaction pays cold history cost again, even on the same daemon. Enforce a client memory budget and fail explicitly if exceeded. Do not fall back to plaintext service storage.

[Encrypted Table](../internal/encryption.md) hashes each physical key. That supports a point lookup but destroys container prefix scans and logical order. Exposing a container prefix would disclose grouping, size and edit locality; encrypted directory pages would add indirection and access-pattern leakage. Neither is required for the first version. Existing ciphertext lengths, timing, Store names and DAG shape remain observable. Keep inner Type, config and errors inside the unlock boundary; preserve wrapper padding and redaction. No secure erasure claim.

## Type attribution and rollout

This proposal **requires** historical Type attribution before enabling writers. The structured codec exists; the following attribution and Doc adapter are requirements, not claims about deployed APIs.

1. Use a new, nonempty, single-segment application Store name (no dots or reserved prefix) to avoid legacy [registration path ambiguity](subtree_index.md). Resolve `_index[name].type` separately for each contribution from verified **main** ancestry including its own declaration. Use the causal maxima, not Store ordering. Identical surviving Types agree; different Types or a removal racing a declaration conflict. A settings-only patch does not redeclare. A later explicit declaration can resolve future writes, not repair past ambiguity. Incomplete history is not absence.
2. Require `docstore:v1` and an explicitly empty config Doc at the requested cut and for every consumed payload. Refuse ambiguous config or a malformed row rather than supplying defaults. The Type checks its own historical config. No core revision field, override or decoder guessing. Metadata-only nodes carry no edits; present empty bytes are invalid. Locked, ambiguous, unknown, invalid or mixed inputs refuse typed materialization and writing, not opaque retention or relay. Preserve existing authorization and verification rules.
3. For example, an offline v0 write stays v0 after a sibling declares v1 and writes v1 in the same Entry. Each branch retains its own interpretation. Refuse their combined Doc view even if the latest declaration uniquely says v1. A writer that has seen v1 must encode v1 or refuse before signing anything, regardless of API call order. For `encrypted:password:v0` resolve inner declarations and config only after authorized unlock at each historical cut, including same-Entry changes.

### Why a new Store rather than a new `Doc::decode`

The current `docstore:v0` uses structural JSON and a [whole-state record](../internal/store_state.md). `DocStore::get` can fall through a staged miss to the complete historical Doc. Other consumers rely on that value type independently of DocStore registration:

- `table:v0` uses Doc deltas containing JSON row text, including through PasswordStore. Its row descriptor is a cache format, not its Type. YDoc's update bytes are separate.
- `SettingsStore` constructs DocStore directly. Genesis, historical settings, auth and delegation use Doc, including atomic replacements. Bootstrap approval reads settings JSON directly. Registry writes `_index` as Doc; EntryBuilder also decodes it directly as JSON.
- PasswordStore's protected config, bootstrap metadata, settings APIs, `ComputedDoc` (`eidetica/doc:v0`) and daemon responses depend on Doc's Serde shape. A Codec change alone cannot migrate them.

Leave these paths and legacy signatures alone. Do not reinterpret v0's atomic flag, repair its reducer here, auto-upgrade a name or depend on a Table redesign. Gate legacy and low-level writer paths as well as the new typed handle. Test old readers and rollback binaries before rollout; isolate incompatible writers or keep v1 disabled where refusal cannot be enforced. Ship readers first. Reverting software does not undo signed writes.

Offer only an explicit **visible copy** from a pinned readable v0 snapshot into a fresh v1 Store. Preserve literal keys, scalar types and visible list order. Allocate new identities; omit tombstones, atomic metadata and history. Refuse an unrepresentable or oversized single contribution without partial import. Verify visible equality before switching callers. Old offline edits do not follow the copy; retain the source for history. There is no automatic reverse conversion.

## Evidence required before release

1. **Reducer and codec, no writers.** Pin canonical bytes and IDs, including same-Entry allocation, malformed references, noncanonical encodings and numeric limits. Generate small valid Store DAGs with diamonds, disjoint roots, independent heights and equal-height CID tie-breaks. Compare an independent ordered interpreter to every binary grouping of short bound streams, including empty chunks, then apply a distinguishing suffix. Shuffle ingestion, duplicate deliveries and withhold a parent. Check full summaries as well as visible results. Negative controls: prune a hidden anchor, re-resolve a stale path, sort printed IDs or concatenate overlapping branches.
2. **Read-only projection.** Compare every point, subtree and paginated walk to the interpreter at intermediate and joined cuts. Include empty and dotted keys, UTF-8, prefix neighbors, deep chains, deleted anchors, exact byte boundaries and oversized first records. Exercise private build failures, competing publishers, clear during a page, disabled retention and rebuild. Check incompatible Type, metadata-only changes and session isolation on warm hits.
3. **Transaction and reader gate.** On disposable databases run the batching and list vectors through each command prefix, cloned handles, abort, freeze races, commit, cold replay, warm reads and clear/rebuild. Assert the expected trees, not just agreement between readers. Repeat with same-Entry registration, unsupported writers, service clients and unlocked wrappers; verify locked refusal and no leaked index. Test legacy settings, auth, bootstrap, Table and rollback fixtures unchanged. Only then enable opt-in writes and visible import.
4. **Measure and document.** Compare identical visible fixtures and query traces with v0 `get` and whole reads. Vary unrelated fields (100, 1,000, 10,000), depth (1, 4, 16), list length, tombstone fraction, history length and fork width independently. Hold target size fixed. Report cold after clear, warm same cut, fresh transaction, one new tip, staged edits, subtree, full walk and no retention separately. Run InMemory, SQLite, PostgreSQL and service, plain and protected. Record versions, seeds, cache limits, repetitions, median and p95 latency, peak memory, Entry loads, record gets/scans, bytes decoded, staged and transferred, and RPCs, separating authorization from data.

The point-read acceptance test is structural: on a warm validated plain view, reading `profile.city` takes two data gets, no scan, no history fold and no unrelated payload as sibling count grows. Demonstrate fewer decoded data bytes than v0 on the wide fixture. Verify the analogous in-transaction local lookup for protected data and report reopen cost separately. Publish cold-build, list-edit and full-read regressions alongside gains. These are targets, not measurements. Require the full Nix matrix, migration guide and compatibility results before release.
