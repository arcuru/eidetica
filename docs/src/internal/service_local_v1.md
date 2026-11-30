# Local service v1 commands

`eidetica.service.v1.Local` (`crates/lib/proto/local_v1.proto`) runs on the same Unix socket as [read-side v1](service_read_v1.md).
The Rust SDK is `eidetica::service::read_v1::LocalClient`.
The local command set is disabled by default, even when v1 reads are enabled.
Neither capability discovery nor a successful read grants command authority.

| Daemon option                          | Commands                                                          | Required authority                                                                                                                                                |
| -------------------------------------- | ----------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--read-v1-password-gated-credentials` | Open an enrolled login, read or compare/exchange its native state | Local password and possession of that login's root key. Only the encrypted anchor is returned before proof, and only after the password check.                    |
| Both local options                     | Register a prepared local login, list login names                 | Caller-held signer with current Admin on the daemon's `_users` tree. Registration allocates a local ID; it creates no Account and grants no database permissions. |
| `--read-v1-local-admin`                | Get public instance metadata, set instance metadata               | The read is public to the socket; the update requires current Admin on the daemon's `_databases` tree, never a caller-supplied admin scope.                       |
| `--read-v1-local-admin`                | List pending requests or finalize an access decision              | Sync enabled and current Admin on the target. Approval records a decision only after the necessary grant exists.                                                  |

The bound login is distinct from an Account locator or a signer who can read that Account.
Local state is the existing native byte record, including activation mappings, sync preferences and the encrypted complete key bundle.
Updates use the exact observed bytes (or absence) as the CAS precondition and the existing daemon Sync refresh.
There is no arbitrary record-access or password-rotation API.
`LocalClient::login` is a root proof and exact login handle, not a new `AccountSession` constructor or a server-side bearer token.

## Custody and listener configuration

The credential option turns off the legacy credential commands on the same daemon and rejects the web dashboard.
Caller-held reads and legacy signer proof continue to work.
The library prevents an unrestricted legacy credential listener and a gated listener from running on the same `Instance`.
Applications using this API must not add an independent credential-export listener or another owner of the same backend.
Neither local command set is exposed on peer Sync or TCP.

The daemon receives the password and may hold decrypted keys briefly while checking the existing credential envelope; the client still signs the proof.
Both the root anchor and a present complete bundle must match the same existing wrapping key and Account locator, and contain the expected root signer.
If the observed state changes during checking, the server refuses rather than substituting a newer record.
A changed or unusable bundle is not a reason to fall back to an old anchor or the legacy RPC.
Checks use two KDF slots and do not queue excess work; disconnecting does not release a slot until its blocking KDF actually stops.
Passwords are not retained in the SDK login handle or emitted in service diagnostics.
These controls restrict release through this process, not access by the host operator, previously exported bundles, allocator or transport copies, or password guessing against a known empty password.

## Proof, results and limits

`GetLocalCapabilities` reports revision 1, producer incarnation and the two enabled switches.
Start `Execute` with the exact encoded `LocalCommand` (including that revision and producer) as the first input frame.
Every command except the public metadata read requires a proof.
After checking the command set and producer, the server sends a per-call challenge with a 16-byte producer ID and 32-byte nonce.
The SDK checks the challenge before sending a password, including after a channel reconnect.
For OpenLogin, send `LoginPassword` after the challenge; the server replies with the encrypted `LoginAnchor` only after the password check.
OpenLogin identifies the signer from the checked anchor; other commands name the public key.
Sign the literal `eidetica.service.v1/Local/Execute` plus one NUL byte, then the producer bytes, the nonce bytes and the 32-byte BLAKE3 digest of the **exact sent** `LocalCommand` bytes.
Do not re-encode the command to compute the digest or include the password in it.
Send the raw Ed25519 signature in `LocalProof`, then half-close.
For exact-login state read or exchange, include the password as a present UTF-8 byte field in `LocalProof`, even if empty; omit it otherwise.
For the public metadata read, half-close immediately after the command frame.

A scalar call returns one matching result and clean gRPC trailers.
Listings stream items and end with `Done` and clean trailers; this distinguishes a successful empty listing from truncated or refused work.
The current local storage handlers assemble the names or pending requests before streaming; per-item framing does not bound that engine scan.
A caller collecting a list must observe the terminal before treating the collection as complete.
Native `AccountInfo`, login-state and access-request payloads use the existing JSON encodings within operation-specific protobuf fields, not a generic JSON RPC envelope.
Local frames are capped at 128 KiB, with a separate eight-call pool and proof/input deadlines, independent of read producer admission.
Oversize commands or responses refuse instead of changing transport.
There is no retry or downgrade after a gRPC failure; after a lost mutation response, reconcile the actual state before repeating the operation.
