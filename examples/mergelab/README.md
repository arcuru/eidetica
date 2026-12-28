# Merge Lab

Two in-memory replicas start from the same database root and write different
colors to the same `DocStore` key without seeing each other's write.
The example copies signed entries between the replicas and verifies them
before reading the new state. It does not use network synchronization.

Both replicas use the same disposable signing key, generated on each run, so
they can write to the same database without setting up separate writers.
This is a shortcut for the demo, not a pattern for sharing keys between peers.

## Run

From the repository root:

```bash
cargo run -p example-mergelab
```

The program prints each replica's tips and color before and after the exchange.
Before the exchange, each replica sees only its own write. After verification,
both replicas retain the two original tips and read the same color. The example
checks that they agree without assuming which color wins.

## Replay competing claims

The same offline transactions also claim one projector. In a separate
`DocStore`, left writes `claim-02` and right writes `claim-01`, each under its
own command key instead of overwriting a shared owner. The program reads the
claims back from the Store. Offline, each replica reports its own claim as
`Accepted`. After the verified exchange, both still have both commands, but
both report `claim-01` as `Accepted` and `claim-02` as `Taken`.

The **application** sorts this fixture's distinct command keys in ascending
lexicographic order and accepts the first claim for each unclaimed resource.
This is not Entry, clock, or arrival order. `Taken` is an application receipt,
not a failed Entry verification. Both views are provisional: a newly visible
claim with an earlier key can change the winner. The fixture does not establish
independent writer identities, fairness, globally unique keys, or consensus.

The run also checks reversed replay input and shows that withholding `claim-01`
lets `claim-02` win. To run the same assertions as a test:

```bash
cargo test -p example-mergelab offline_claims_keep_both_intents
```
