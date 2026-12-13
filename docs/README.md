# Eidetica Documentation

The [development site](https://docs.eidetica.dev) pairs this mdBook with [development rustdoc](https://docs.eidetica.dev/rustdoc/eidetica/). Deployment follows successful main CI and can lag the checkout. For a stable release, choose the matching published version on [docs.rs](https://docs.rs/eidetica) rather than assuming its API matches main.

Start with the [book contents](src/SUMMARY.md), [SQLite walkthrough](src/user_guide/getting_started.md) or [peer sync example](src/user_guide/synchronization_guide.md). [Internals](src/internal/index.md) explains the implementation; [design documents](src/design/index.md) also include proposals.

## Building and Testing

- **Build book and API**: `just doc book` (`mdbook build docs` alone doesn't generate rustdoc)
- **Serve docs**: `just doc serve` or `mdbook serve docs --open`
- **Check local links and run book doctests**: `just doc test`
- **Reproduce the Nix checks**: `nix build -L .#doc.test .#doc.links`

## Code Examples in Documentation

### Compilable Examples

List reader-facing chapters in [SUMMARY.md](src/SUMMARY.md). Doctest discovery is independent of navigation: a passing example can still be missing from the published book.

### How It Works

The `eidetica-book-tests` crate (`crates/book-tests/`) auto-discovers all markdown
files in `docs/src/` via a build script and includes them as doc comments using
`#[doc = include_str!()]`. This lets `cargo test --doc` compile and run every
fenced Rust code block through cargo's normal dependency resolution.

This approach avoids the E0464 "multiple rlib candidates" errors that occur with
`mdbook test -L`, which breaks when cargo builds dependencies with different
feature sets (common in workspaces with complex dependency trees).

```bash
just doc test
├── just doc links                              # Check documentation links
└── cargo test --doc -p eidetica-book-tests     # Test all book examples
```

### Testing Strategy

- Code blocks marked with ` ```rust ` are compiled and validated
- Code blocks marked with ` ```rust,ignore ` are shown but not tested

Lines prefixed with `#` are compiled but hidden by default. State required imports, features and setup in the visible instructions or tell readers to expand the hidden lines. Test standalone manifests separately: the book crate supplies its own dependencies. In particular, run the SQLite program in a fresh application directory and check its output after reopening. The offline link check doesn't verify external URLs.

## Writing Documentation Examples

### Tested Examples

Template for examples that should be compiled and validated (it might be best to view these unrendered):

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, NewAccount};
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
// Open an Instance by URL — `memory://` is an ephemeral in-process backend.
let (_instance, _) =
    Instance::connect_or_create("memory://", NewAccount::passwordless("alice")).await?;

// Your example code here
# Ok(())
# }
```

### Illustration Examples

Template for examples that demonstrate concepts but can't be tested due to external requirements.
Name the reason, and point to where the same workflow is executed:

<!-- Code block ignored: Binds a public interface and needs a second host; the loopback two-peer walkthrough in user_guide/synchronization_guide.md runs the same calls -->

```rust,ignore
use eidetica::sync::transports::http::HttpTransport;

// Host A: listen on a reachable interface and share a database
let sync = instance.sync().unwrap();
sync.register_transport("http", HttpTransport::builder().bind("0.0.0.0:8080")).await?;
sync.accept_connections().await?;
database.share().await?;
let ticket = database.ticket().await?; // eidetica:?db=bafyr4i...&pr=http:192.168.1.1:8080

// Host B: the ticket locates the database; host A's auth settings decide access
let database = user
    .join(&ticket, &key, Permission::Write(10), SyncSettings::on_commit(), None)
    .await?; // or SyncError::BootstrapPending until an administrator approves
```

Prefer a runnable loopback version (bind `127.0.0.1:0`) when the behavior does not depend on a real network.

### Guidelines

1. **Test core API usage examples** - Make examples testable whenever possible
2. **Hide setup code in tested examples** - Use `#` prefix for imports, extern crate, function signatures, and boilerplate that aren't relevant to the concept being taught
3. **Focus on concepts** - Show the important API calls and configuration patterns, hiding irrelevant scaffolding
4. **Add explanations for ignored blocks** - Always use `<!-- Code block ignored: reason -->` comments before ` ```rust,ignore ` blocks
5. **Keep tested examples simple** - One concept per example, minimal external dependencies
6. **Use proper error handling** - Return `eidetica::Result<()>` and handle errors appropriately
7. **Check navigation** - Preview the chapter from the book contents and follow its links

## Writing Style

### Describe Current State Only

Documentation should describe what the system does now, not how it got there:

- **Good**: "The sync system uses a command pattern for async operations"
- **Bad**: "The sync system has been updated to use a simpler command pattern"

### Avoid Change Language

Never use words that imply historical changes:

- ❌ "simplified", "improved", "changed", "updated", "now", "new"
- ❌ "Before X, the system had no way to..."
- ❌ "This was added to solve..."

### Be Direct

State what components do and how they work:

- **Good**: "BackgroundSync uses direct sync tree access for peer data"
- **Bad**: "BackgroundSync now uses simplified direct access instead of commands"

### Focus on Behavior

Document the current architecture, APIs, and behavior patterns without historical context. Readers don't need to know what the system used to do—they need to know what it does.

### Testing Changes

- Test all examples: `just doc test`
- Run workspace doctests: `just test doc`
- Local preview: `just doc serve`
- CI validation: Examples tested automatically in pull requests

### Troubleshooting

If book tests fail:

1. Check imports use valid module paths from the eidetica crate
2. Run `just doc test` separately to isolate issues
3. New markdown files in `docs/src/` are auto-discovered; no manual registration needed

Tested examples use the real API directly, ensuring documentation stays accurate as the codebase evolves.
