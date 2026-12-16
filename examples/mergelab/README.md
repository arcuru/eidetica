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
