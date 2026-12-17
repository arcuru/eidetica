# Signed submission on service v1

`eidetica.service.v1.Writes/Submit` streams one already signed Entry over the opt-in Capture Unix socket (`service-read-v1` feature). The socket stays read-only unless the daemon calls `ReadServer::with_signed_submission()` before `run`. `ReadClient::submit_signed_entry` takes a caller-held transport key, the intended database ID and the signed Entry. `Transaction::prepare_entry` builds and signs from an existing transaction's fixed parents and staged changes without persisting it. The SDK does not rebase, re-sign or fall back to a legacy write. `Instance::connect` and ordinary `Transaction::commit` are unchanged.

As with the legacy service's signer challenge, authentication for submission proves possession of the caller's key without requiring enrollment. The proof here is bound to this RPC and Entry. A caller with socket access need not be a database member: the daemon decides write validity from the Entry's own signature and the database's existing verification rules, not the transport key. Only existing databases with a locally Verified root are eligible. The daemon denies genesis Entries, unknown databases and the native `_users` database before storage. There is no login or credential exchange, server signing, decryption, or peer operation.

## Request

1. Check `GetCapabilities` for revision 1 and both upload limits: `submit_entry_bytes` and `submit_chunk_bytes`. If either is zero (including an absent field), submission is unavailable. Clamp each advertised limit to the corresponding local limit.
2. Send a `SubmitHeader` with the revision, canonical database and Entry CID strings, canonical Entry byte length, and prefixed transport public key (`ed25519:` or `ml-dsa-44:` with standard padded base64). Leave `require` empty; this revision supports no required extensions. The body is exactly one signed Entry in its existing DAG-CBOR encoding, not CAR and not a Protobuf Entry.
3. Unless the daemon terminates early, receive one `Challenge`. Validate its 16-byte producer against the capability reply and its 32-byte nonce. Sign the following bytes, using `u32` (big-endian) and `field(x)` (a `u32` byte length followed by `x`):
   - Literal `eidetica.service.v1/Writes/Submit` followed by one NUL byte, then `u32(revision)`, `u32(entry_bytes)`.
   - `field(producer)`, `field(nonce)`, `field(database)`, `field(entry)`, `field(public_key)`. Strings are UTF-8.
4. Send the raw signature for the transport key's algorithm, then nonempty chunks, then `Finish` and a clean half-close. The challenge is specific to this RPC. The server requires explicit `Finish` and end-of-input, exact length, matching CID, canonical signed Entry encoding and database membership before attempting any write.

## Outcomes

Only a `SUBMIT_VERIFIED` terminal with the expected producer, database and Entry CID followed by clean gRPC `OK` trailers acknowledges a commit. The daemon stores the complete candidate as `Unverified`, runs its existing admission pass, then checks the status of that exact Entry. An unrelated Verified Entry is not a success.

A typed refusal, unsupported revision, denial, invalid upload or limit ends the call before admission. `NOT_VERIFIED` means the exact Entry did not reach Verified at the check, and may still be stored. Loss, timeout, invalid response or missing trailers once the SDK has released the proof can mean the daemon already committed; the SDK reports `CommitError::Uncertain` with the Entry ID. Dropping the call during admission gives the caller no verdict either. Resolve the exact ID's admission in the intended database before retrying. Raw byte presence is not confirmation. None of these outcomes triggers automatic replay.

## Bounds

The message cap is 128 KiB; each data fragment is at most 64 KiB. A single Entry can span many messages, up to the 32 MiB submission limit; an Entry above the limit is rejected, not split into new Entries. Submit many individually eligible Entries using separate calls; there is no batch-sized aggregate upload or partial-batch commitment.

The listener has four concurrent submission slots separate from the read producers. The daemon can refuse before taking any Entry bytes when slots are occupied. It validates the advertised length and proof before reserving the request-local staging buffer. The SDK encodes and streams one caller-owned Entry at a time. The daemon bounds waits for proof, upload and the admission reply. Truncation and cancellation before admission release staging without applying the Entry. The 30-second admission reply timeout does not cancel admission. The admission task retains its slot through verification and publication, including write hooks, even after a timeout or disconnect. Backend failure does not undo changes already made. These are limits on upload staging and the RPC, not a memory bound on backend verification, which may inspect previously stored history.
