# Identity membership

An Identity is an ordinary database whose Auth records explicit member keys.
`AccountSession::create_identity` gives its initial key Admin and sets a global Read floor.
Anyone who can obtain the public Identity history can read it; reading it does not make their key a member.
Don't put secrets in an Identity.

An Account can refer to zero or more Identities by name. `identity_id(name)` reads that portable reference without opening the Identity, importing keys or granting access to it.
`tracked_identity(name)` and `identities()` read this installation's choices; `get_identity(name)` opens an already active selection, never activates or creates one.
Use an Identity only when you want its explicit signing context. `acting_as(&key_id, None)` is still the direct-key path.
An existing Identity can be reused as the owner of an [app or group Account](linked_accounts.md); an app's own login key need not be an Identity member.

## Create and select an Identity

Use one initializer for a name. Separate installations can otherwise create distinct roots before either sees the other's Account reference.
An error after creation can carry the committed root via `Error::created_database_id`; reuse that root instead of retrying creation blindly.

```rust
# use eidetica::{Instance, NewAccount, auth::{AuthKey, Permission}, backend::database::InMemory};
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
let (_instance, mut account) = Instance::create_backend(
    Box::new(InMemory::new()), NewAccount::with_password("owner", "local password"),
).await?;
let first = account.get_default_key()?;
let identity = account.create_identity("team", &first).await?;
assert_eq!(account.identity_id("team").await?.as_ref(), Some(identity.root_id()));

let second = account.add_private_key(Some("other local key")).await?;
identity.add_key(&second, AuthKey::active(None, Permission::Write(5))).await?;
let selected = account.select_identity_key("team", &second).await?;
assert_eq!(selected.key_id(), &second);
assert_eq!(identity.key_id(), &first); // The earlier handle is still bound to first.
# Ok(())
# }
```

Selection requires a private key the caller already holds and explicit active membership for that key. On a new installation, generate a new key and request membership rather than copying your other installation's key.
`Identity::database()` gives the underlying Database. To sign for a different database that delegates to the Identity, use `Identity::open_database(target_id)`; it uses this Identity's root and does not fall back to another Identity or a direct grant.
The target's [delegation bounds](authentication_guide.md) still apply. A reference in an Account is not a delegation.

## Change or revoke membership

To change the key selected for a tracked Identity, generate a new local key and have an authorized Identity Admin grant it membership with `Identity::add_key`. Choose it with `select_identity_key` and verify the new handle works before an Admin revokes the old grant with `Identity::revoke_key`. This edits membership on that Identity; it does not remove direct grants on other databases. When delegated Read changes depends on the read path below.

`forget_identity(name)` removes only this login's local tracking and selection. It does not revoke a key, delete the Identity, drop its Account reference, disable database sharing, or rebind existing handles. A revoked member can still have public Read, and revocation is not an instant rewrite of every peer's view or of historical authority. See [what unlinking, forgetting and revoking change](linked_accounts.md#unlink-forget-or-revoke).

## When delegated Read changes

For `StateReader::capture` of a Verified Snapshot, the target database's current Verified Snapshot determines which version of the Identity to check. The target adopts that version by committing a delegation pointer in its settings. Syncing newer Identity entries or committing ordinary Store data does not update the pointer.

Suppose your key can read a target only through its delegation to a team Identity:

1. The Identity grants your key Read. Capture is still denied: the target points to the Identity before the grant.
2. The target updates its delegation pointer to include the grant. Capture now succeeds if the engine has locally Verified history for that pointer.
3. The Identity revokes your key. Capture still succeeds because the target still points to the grant.
4. Someone commits ordinary data to the target. Capture can return the new target Snapshot; its delegation pointer still selects the grant.
5. The target updates its pointer to include the revocation. Capture is now denied.

Reading a specific historical Snapshot with `StateReader::read_doc` follows a different rule. The requested Snapshot must be reachable in the target's Verified history, and your key must have Read at either the current target Snapshot or the requested one. Once the target adopts the grant, the current grant lets you read a Snapshot from before step 2. After step 5 you can still read a Snapshot from steps 2–4 whose pointer includes the grant, but not one from before step 2. A grant at an intervening Snapshot does not count. Holding a Snapshot from an earlier Capture does not itself grant Read.

The legacy JSON `GetStoreState` operation checks live delegated Read at the serving engine's latest Verified Identity frontier. Once that engine verifies step 3, the legacy check can deny access even though Capture still succeeds. See [Snapshot-bound State](../internal/service.md#snapshot-bound-state) for the internal authorization rules.

## Add a second laptop's device key

Use this flow when the second laptop should replicate databases in the background, without using a user's Account key for that sync. Suppose Notes and Projects already delegate to Team, and the owner is sharing both databases. The owner approves one Read membership on Team; choosing Notes and Projects on the second laptop does not add grants to them.

Enable sync and a listening Iroh transport on both installations to allow protected background sends. Give the second laptop the Team ticket, the expected owner peer key, and both database IDs through your app's trusted onboarding channel. The owner can obtain the ticket with `team.database().share_ticket().await?`. The second laptop's listener address lets the owner's device find it; save it with `owner_sync.add_peer_address(&device, address).await?` after discovering the peer. The address grants no access.

```rust,no_run
use eidetica::{AccountSession, Error, ID, PublicKey, Result,
    account::Identity, auth::Permission,
    sync::{DatabaseTicket, Sync, SyncError}};

// Laptop 2: call once to request membership, then again after owner approval.
async fn request_device(sync: &Sync, team_ticket: &DatabaseTicket) -> Result<bool> {
    match sync.request_device_membership(team_ticket, "Laptop 2").await {
        Ok(()) => Ok(true),
        Err(Error::Sync(e)) if matches!(*e, SyncError::BootstrapPending { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

// Laptop 1: `confirmed_device` is the key the owner compared out of band
// against Laptop 2's Instance ID. The request label alone is not identity.
async fn approve_device(
    owner: &AccountSession, owner_sync: &Sync, team: &Identity,
    confirmed_device: &PublicKey,
) -> Result<()> {
    for (id, request) in owner.pending_access_requests(team.root_id(), team.key_id()).await? {
        if &request.requesting_pubkey == confirmed_device
            && request.require_direct_key && request.requested_permission == Permission::Read
        {
            return owner.approve_bootstrap_request(owner_sync, &id, team.key_id()).await;
        }
    }
    Err(SyncError::PermissionDenied("no matching Read membership request".into()).into())
}

// Laptop 2: run after request_device returned true and the targets adopted the grant.
async fn sync_selected(
    sync: &Sync, owner: &PublicKey, notes: &ID, projects: &ID,
) -> Result<()> {
    sync.sync_tree_with_peer(owner, notes).await?;
    sync.sync_tree_with_peer(owner, projects).await
}
```

If the second laptop already holds a private Team replica that its device key cannot read, `request_device_membership` fails locally before contacting a peer. An Account key that can read Team does not substitute for the requesting device key. The request path does not reconcile the held replica with a remote grant or revocation.

Pending doesn't grant access. A successful membership request confirms that the second laptop has verified its explicit device grant on Team. That alone does not make a target readable: each target must adopt the grant in its Verified history, for example through an ordinary write using the existing `team.open_database(target_id)` signing context. No per-target Auth edit is needed. Once each target adopts the grant, the two pulls can bring their replicas up to date. If the owner has on-commit sync enabled, it can also send new entries to that device over Iroh.

If either authorized target pull exceeds Iroh's response limit, [retry that pull explicitly over HTTP](synchronization_guide.md#recover-a-large-history-over-http) using the same owner and device key. This is not an automatic fallback or a second membership request.

A target's delegation bounds still apply, including any minimum permission that promotes Read. Enrollment neither opens an Account session nor changes its write signer. `request_device_membership` uses the same ordinary bootstrap when the selected root is an Account database; sharing that Account and configuring a login on another installation are separate steps in [linked Accounts](linked_accounts.md#reuse-the-root-on-another-installation).

### Remove the device's membership

Revoke the device key on Team. Live membership checks, such as reads through a live Identity-bound service handle, stop accepting that grant once the serving engine verifies the removal. Peer replication is different: the peer checks the Verified cut of **each target**. Revoking on Team alone does not stop new protected pushes or ordinary pulls through a target that still records the grant.

Have both Notes and Projects adopt the removal. An ordinary write with the existing `team.open_database(target_id)` signing context can advance the cut without editing Auth, as it did for the grant. Alternatively, [update the delegation pointer](authentication_guide.md#removing-a-key-from-a-delegated-identity) in each target's Settings. Check that the removal is recorded in each target's Verified history on the peer serving or sending it. Once Notes adopts the removal, the owner no longer pushes new protected Notes entries to the device or serves its ordinary Notes pulls through that grant, even if Projects still authorizes both. Other peers may still be behind.

Removing the grant does not erase copies, invalidate historical signatures, or withdraw independent access. An explicitly selected [historical pull](synchronization_guide.md#delegated-proofs-and-historical-reads) can still return an older authorized cut and its ancestry, including writes that target recorded under the old grant before adopting the removal. It does not return newer descendants. For application reads of specific Snapshots, see [When delegated Read changes](#when-delegated-read-changes).

## Join an existing Identity from another installation

If you are setting up a second installation of the same Account, [join that Account and register its local login](linked_accounts.md#reuse-the-root-on-another-installation) first. Then request only the memberships you need from that login.

1. On the sharing installation, enable sync and a listening transport. Call `identity.database().share_ticket().await?` on its session-owned handle. Send the locator through your normal onboarding channel; the ticket contains no private key or authority. Compare the ticket root to the expected Identity root or the Account's `identity_id(name)`, if present. If there is no reference yet, registration attempts to write one, so the requesting login needs Write access to its Account for that step.
2. The requester generates or selects a key held on **its own** installation. Call `register_identity` with the ticket, that key, the requested permission and explicit local `SyncSettings`. It returns `IdentityRegistration::Pending` if peer approval is needed, even if the public root is already replicated. A valid existing explicit grant can satisfy the request without a new approval.
3. An approver on the sharing peer uses a proven current **direct Admin** key for that Identity root. Inspect `pending_access_requests(root, admin_key)`, verify who is requesting membership out of band, and decide whether to grant the exact requested permission. Key proof is not proof of a person's identity. If approving, first sign the ordinary Auth grant using the Identity's admin handle, then call `complete_access_request(root, request_id, admin_key)`. To deny, call `reject_access_request` on the same root and request instead, without adding a grant.
4. The requester explicitly repeats `register_identity` with the same name, root, enrollment key and requested permission. `Active(identity)` means membership was verified and local tracking completed. A rejection is an error and remains terminal for that exact request. Changing root, enrollment key or requested permission for the same tracked name is a conflict, not a replacement.

While enrollment is pending, `tracked_identity(name)` exposes the requested preferences through `pending_sync_settings()`. Once active, read the current preferences from `identity.database().sync_settings().await?` or from `account.tracked_database(identity.root_id()).await?`. Use `identity.database().share().await?` or `stop_sharing().await?` to change sharing, including after key rotation. Neither requires a ticket or the enrollment key. Retrying registration can repair local tracking, but it does not overwrite current database preferences.

```rust,no_run
use eidetica::{AccountSession, Result, account::{Identity, IdentityRegistration, SyncSettings},
    auth::{AuthKey, Permission, crypto::PublicKey}, sync::DatabaseTicket};

async fn request_membership(
    session: &mut AccountSession, ticket: &DatabaseTicket, key: &PublicKey,
) -> Result<IdentityRegistration> {
    session.register_identity("team", ticket, key, Permission::Write(5), SyncSettings::on_commit()).await
}

async fn approve(
    session: &AccountSession, identity: &Identity, id: &str, key: &PublicKey, permission: Permission,
) -> Result<()> {
    // Call only after inspecting this request and deciding to grant its authority.
    identity.add_key(key, AuthKey::active(None, permission)).await?;
    session.complete_access_request(identity.root_id(), id, identity.key_id()).await
}
```

These calls work with embedded instances or connected clients. Start the network listener on the peer that shares the Identity; a connected client does not start its own sync engine. The client signs proofs and grants, and the daemon runs the network exchange and verifies submitted Entries.

The signed grant and recorded decision are separate commits. If the second fails, inspect the existing grant and retry finalization; do not blindly resubmit a settings update. If verified membership has arrived separately, `activate_identity(name)` explicitly checks the local grant and activates the local selection. It does not contact the peer, change the request status, or rewrite database sync preferences. Once the Identity is active, retrying `register_identity` refreshes local tracking only. It cannot finalize a pending request on the peer. Local activation is not proof of a peer decision or of global catch-up.

Register separately for each required Identity. The [ticket-join tests](https://github.com/arcuru/eidetica/blob/main/crates/lib/tests/it/service_ticket_join.rs) cover approval, rejection and a fresh key requesting membership on an already replicated public Identity. See [the bootstrap lifecycle](../internal/bootstrap.md#identity-membership) and [Accounts design](../design/accounts.md#identity-references-and-activation) for the request and authority details.
