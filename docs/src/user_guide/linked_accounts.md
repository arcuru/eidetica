# Linked Accounts and app login

An **Account** is a database for a person, group, or app. Identify it by its root ID, not by its display name or local login name. An **Instance** owns a local backend and, when enabled, its own sync engine. An embedded application opens the backend itself; a connected application uses `Instance::connect` to talk to the local daemon that owns it.

An **AccountSession** is the unlocked handle you use on that installation. `session.account().id()` tells you which Account it opens. Signing uses keys held by the session or supplied by your application. An **Identity** is a different database that declares member keys; you can act through one when a target delegates to it, or use a direct key without any Identity. An Account can name many Identities or none.

Use the same app Account root on every installation. Each installation generates its own keys and obtains its own grants. Its local login bundle contains the Account root ID and just the private keys configured for that login; syncing the Account does not sync the bundle. An encrypted daemon-held bundle is a convenience, not a requirement for [opening an Account with your own signer](account_credentials.md).

Organize related Accounts with `set_reference("accounts", alias, root_id)` and find them with `reference("accounts", alias)`. The convention works at any depth, with no automatic traversal. The `identities` namespace names Identity roots; applications can use other namespaces for their data roots. An alias is nonempty and has no dots.

Anyone who can read an Account can see its references. A reference does not grant access to its target, copy keys, or start synchronization. The target's Auth is what matters.

## Provision an owned app and log in

On a new embedded backend, `Instance::create_backend` takes the first administrator's `NewAccount` and returns its unlocked session. Use `login_account` on subsequent opens. For a daemon, [initialize it and start it](service.md) first, then connect to its Unix socket and log in as that installation's administrator. `Instance::connect` does not create a new Account or log in by itself.

Run setup once per app Account, as an Instance administrator with write access to the organizing Account. Pick an active administrator of the owner Identity with stronger priority than `Admin(20)` (a smaller number). Use `create_identity` if you need a new Identity, or pass an existing [`Identity`](identity_guide.md) handle. Choosing an existing Identity does not create another one or change its membership.

Here the person bootstraps an embedded Instance as its administrator. The app gets a separate protected login on that same Instance:

```rust
# use eidetica::{Instance, NewAccount, backend::database::InMemory};
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
let (instance, mut person) = Instance::create_backend(
    Box::new(InMemory::new()), NewAccount::with_password("alex", "personal example password"),
).await?;
let owner_key = person.add_private_key(Some("owner Identity key")).await?;
let owner = person.create_identity("work", &owner_key).await?;
let app_root = person.admin().await?.provision_owned_app(
    "notes", &owner, NewAccount::with_password("notes-local", "app example password"),
).await?;
assert_eq!(person.reference("accounts", "notes").await?, Some(app_root.clone()));

let app = instance.login_account("notes-local", "app example password").await?;
assert_eq!(app.account().id(), &app_root);
assert_eq!(app.account().get_name().await?, "notes");
let key = app.get_default_key()?;
assert_eq!(app.list_keys()?, vec![key.clone()]);
let acting = app.acting_as(&key, None)?; // Direct Auth; no default Identity.
let app_db = acting.open_database(&instance, &app_root).await?;
assert_eq!(app_db.current_permission().await?, eidetica::auth::Permission::Admin(20));
assert!(acting.open_database(&instance, person.account().id()).await.is_err());
# Ok(())
# }
```

For a daemon, give the app a **separate connection** and only its local login name and password. Do not log the app in over the person's connection: one connection has one current login. The daemon stores the encrypted login bundle, while unlock and signing happen in the client. Use distinct nonempty passwords. Separate credentials limit what each key can do; still restrict access to the socket and backend files to trusted processes. See the [service security model](../internal/service.md#security-model).

The app can administer its own Account subject to the [priority rules](../design/accounts.md#explicit-genesis-authority). The app key is not a member of the owner's Identity. The app Account does not point back to the personal Account. When permitted, ordinary login can add the existing best-effort Read grant for the installation's device key on this Account. It does not authorize background access to other roots.

## Create a group Account or use just a key

A group can delegate its Auth to an Identity already used elsewhere. This uses the chosen member as the actual signer, leaves the group key policy in the group Auth, and places a discovery link in the person's Account:

```rust,no_run
use eidetica::{Account, AccountSession, Instance, Result, ID, account::Identity,
    auth::{AuthSettings, Permission, types::PermissionBounds}, database::DatabaseKey};

async fn organize_group(instance: &Instance, person: &AccountSession, team: &Identity) -> Result<ID> {
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(team.as_delegation(PermissionBounds {
        max: Permission::Admin(0), min: None,
    }).await?)?;
    let signer = DatabaseKey::with_identity(
        person.get_signing_key(team.key_id())?, team.delegation_key().await?,
    );
    let group = Account::create(instance, signer, "Working Group", auth).await?;
    person.set_reference("accounts", "group", group.id()).await?;
    Ok(group.id().clone())
}
```

If no Identity is needed, add an explicit direct `AuthKey` to `AuthSettings` for the key that signs `Account::create`. Do not insert any Identity reference unless you want it visible to readers. `AccountSigner::new(root_id, key)` and `AccountSession::from_signer` open without a registered login; `InstanceAdmin::register_account_login` instead sets up an ordinary login for a key with an existing active direct grant. Creating an Account with explicit Auth does not register a login or give the creator an extra grant.

## Data roots need their own Auth

If the app stores a data root under `notes`/`list`, `reference("notes", "list")` returns its ID. Use a login's configured target mapping with `open_reference`, or pass the ID to an explicitly selected `AccountSigner`. Neither lookup nor open installs a key or adds a grant.

- **Direct grant:** put the app installation's public key in the data database's Auth. Other installations of the app cannot use this grant. Add separate target grants when needed.
- **Delegation:** explicitly put the app Account and a verified snapshot in the data database's Auth with suitable `PermissionBounds`. Build an acting handle that names this exact path and actual key. The target must be able to verify the path, including any newer snapshot used to prove later membership. The following example opens a target already configured this way:

```rust,no_run
use eidetica::{AccountSession, Database, ID, Instance, Result,
    auth::{crypto::PublicKey, types::{DelegationStep, KeyHint, SigKey}}};

async fn open_delegated_list(instance: &Instance, app: &AccountSession, key: &PublicKey,
    target: &ID) -> Result<Database> {
    let direct = app.acting_as(key, None)?;
    let root = app.account().id();
    let account_db = direct.open_database(instance, root).await?;
    let path = SigKey::Delegation {
        path: vec![DelegationStep {
            tree: root.clone(), tips: account_db.snapshot().await?.into_tips(),
        }],
        hint: KeyHint::from_pubkey(key),
    };
    app.acting_as(key, Some(path))?.open_database(instance, target).await
}
```

Choosing a new acting handle does not change older handles. If the selected path fails, an explicit handle does not try the same key's direct grant or another Identity. When creating data databases, provide their full initial Auth to [`Database::create`](authentication_guide.md#creating-with-explicit-authority). A lower-priority app administrator can sign genesis while preserving a stronger owner grant; it does not get a second Admin grant from being the creator.

## Reuse the root on another installation

Reopen the **same Account root** on the new installation. Do not run `provision_owned_app` again or copy a private key or login bundle. The following is a manual Rust API flow; the CLI does not combine these steps into a second-device login command.

### 1. Share the existing root

Enable sync on both installations and accept connections on the sharing peer, using a reachable [transport](synchronization_guide.md). For connected clients, configure sync and the transport on the daemon, not on the client. An app can offer two share actions. Show the selected root alongside its display name so the sharer can confirm which database the recipient will request:

| Action           | Rust call                                                                          | Scope of the request                                                                                                                                                                           |
| ---------------- | ---------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Share Account X  | `session.open_database_with_key(&account_id, &key).await?.share_ticket().await?`   | Request access to X only, without joining an Identity. If the Account isn't yet tracked, first call `track_database(&account_id, &key, SyncSettings::disabled())` with a key authorized for X. |
| Share Identity Y | `identity.database().share_ticket().await?` on the selected active Identity handle | Request membership in Y. An approved member can exercise rights that other databases already delegate to Y; naming Y in a reference is not such a delegation.                                  |

Both return the same kind of database ticket. Send it and confirm the expected root over your onboarding channel. Sharing turns on the local sharing preference for that root, not every referenced root. A ticket locates a database and peer; it does not approve a key. If ticket creation fails after sharing was enabled, retry `ticket()` or explicitly stop sharing.

If the Account history uses delegation (including genesis of an owned app Account), the joining installation needs the proof to verify that history. In the example tests, the sharing installation gets a ticket for its public owner Identity with `identity.database().share_ticket()`. Before joining, the receiving installation's sync host fetches it with `Sync::sync_with_ticket`. This obtains public proof without installing a member key. A connected client has no `Sync` of its own. Ticket bootstrap can also request bounded proof from the serving peer, but for connected joins the daemon must be able to fetch it with its own device key. Do not substitute a private organizer's history for an independent persona's proof. See [current recovery limits](bootstrap.md#current-recovery-limits).

### 2. Request and approve Account access

On the new installation, log in with its existing local administrator account. Generate a fresh key there with `add_private_key(Some("notes on this installation"))`. This keeps the key available locally for retries without depending on the Account being joined. Use the same key and an explicit permission in `join`; `SyncSettings::disabled()` still allows this foreground transfer.

```rust,no_run
use eidetica::{AccountSession, Database, Result, account::SyncSettings,
    auth::{Permission, crypto::PublicKey}, sync::DatabaseTicket};

async fn join_notes(
    local: &mut AccountSession, ticket: &DatabaseTicket, key: &PublicKey,
) -> Result<Database> {
    local.join(ticket, key, Permission::Write(30), SyncSettings::disabled(), None).await
}
```

`BootstrapPending` means wait for a decision, not that the new key has access. Retrying the same root, key and permission while pending identifies the same request. On the sharing installation, a **direct Admin of the target Account** uses `pending_access_requests(root, &admin_key)`. Check the root, public key and requested permission, and verify the requester's identity independently. The key proof establishes possession, not who is holding it.

To approve, use a database handle bound to that Admin. In a normal settings transaction, call `set_auth_key(&request.requesting_pubkey, AuthKey::active(None, approved_permission))` and commit. Then call `complete_access_request(root, &request_id, &admin_key)`. Finalization checks existing Auth; it does not add a key. It refuses approval if the actual grant does not satisfy the request. To offer weaker access, decide on that scope explicitly and have the requester use that permission instead. To deny the request, call `reject_access_request` **without** adding the grant. `BootstrapRejected` is terminal for that request; don't loop or create a replacement Account. A key that can only read or write the Account cannot list or decide its requests. A delegated-only Admin may be able to sign a valid Auth update, but these session request-listing and decision methods take a direct Admin key.

Repeat `join_notes` after approval. Check that the returned root matches the ticket and that `current_permission()` meets the request. Read permits reading, not writes. Write permits data operations, not Auth changes. An Admin's grant is still subject to the existing priority rules. If the grant committed but recording the decision failed, inspect both before retrying; don't blindly reapply the grant. Missing proof history, a held replica the key cannot read, or a lost connection is not a successful join. See the [current recovery limits](bootstrap.md#current-recovery-limits).

### 3. Register and reopen the local login

`join` tracks access under the session that requested it. It does not turn that session into the joined Account's login. With the new installation's administrator, wrap the same locally held key for the now-accessible root and open the new login separately:

```rust,no_run
use eidetica::{AccountSession, Instance, NewAccount, Result, ID, auth::crypto::PublicKey};

async fn register_notes(
    local_admin: &AccountSession, separate_client: &Instance, root: &ID,
    key: &PublicKey, password: &str,
) -> Result<AccountSession> {
    local_admin.admin().await?.register_account_login(
        root, local_admin.get_signing_key(key)?,
        NewAccount::with_password("notes-here", password),
    ).await?;
    let notes = separate_client.login_account("notes-here", password).await?;
    assert_eq!(notes.account().id(), root);
    Ok(notes)
}
```

For embedded use, `separate_client` can be the same Instance. For connected use, open a separate connection to the **same local daemon** with `Instance::connect`. The administrator registers an encrypted, installation-local bundle; unlock and signing happen on the client. Later, use `login_account` again with the local name and password. `register_account_login` requires an existing active direct key grant, as well as Instance administration. It will not fetch the Account, approve the key, or overwrite an existing login. After an uncertain registration result, check whether the intended login already unlocks the expected root with the expected key before repeating it. If the key already has sufficient delegated authority and you don't need a registered login, use [a caller-held signer](account_credentials.md) with its actual delegation instead of adding a redundant direct grant.

### 4. Select only the Identities and data you need

Use `identity_id(name)` to read an Account reference and compare it with the Identity ticket. Even if the public history is present, `get_identity(name)` does not make the key a member. Follow [Identity membership](identity_guide.md#join-an-existing-identity-from-another-installation) for each needed Identity: call `register_identity` on the **new Account login**, have an Admin of that Identity approve the separate request, and retry registration until it returns `Active(identity)`. Use `identity.database()` to sign an ordinary write, or `identity.open_database(target)` where the target delegates to it. An unrelated or independent persona is not auto-enrolled. Choose sync preferences separately; activation does not enroll the daemon's device key for ongoing private sync.

Fetch each application database explicitly. A target with only a direct grant for the first installation's key requires its own grant for the new key. A target that already delegates suitable permissions to this Account can accept the new member with verified Account proof, without editing the target's Auth. The tests fetch a target with public Read, then open it with the [explicit delegation](#data-roots-need-their-own-auth) to sign a write. Public Read is only the acquisition route; it does not confer Write. For private targets, arrange authorized acquisition and proof separately. This flow does not discover delegated access automatically on connected clients.

The embedded and Unix-connected versions of this flow both run in [`linked_accounts_tests.rs`](https://github.com/arcuru/eidetica/blob/main/crates/lib/tests/it/account/linked_accounts_tests.rs). On Unix, run them from the repository; they create two temporary installations and use a loopback peer transport:

```bash
nix develop -c nix run .#test-inmemory -- -E 'test(test_owned_app_embedded) | test(test_owned_app_service)'
```

## Join through one Identity approval, then reopen

Use this route instead of requesting direct Account access if the private Account already delegates to the selected Identity. The sharer sends two ordinary tickets: one for that Identity and one for the Account. Confirm both root IDs and the serving installation's public key (`Instance::id`) independently. The Account ticket is a locator, not a second approval request.

On the recipient, unlock an existing protected local login and generate a key with `add_private_key`. Call [`register_identity`](identity_guide.md#join-an-existing-identity-from-another-installation) with the Identity ticket and that key. An existing Identity Admin verifies the request, adds the key with an approved permission, and completes the request. Retry registration with the same key, root and requested permission until it returns `IdentityRegistration::Active(member)`. Fetching the Identity's public proof alone is not membership.

With that active member handle, fetch the **separate** Account ticket. This works embedded or over a connected Unix service; the application keeps the private key. Use an authenticated encrypted peer transport such as Iroh over untrusted networks. The signed pull does not provide transport encryption.

```rust,no_run
use eidetica::{Account, AccountSession, Result, account::Identity, sync::DatabaseTicket};

async fn fetch_group(
    local: &mut AccountSession, member: &Identity, account_ticket: &DatabaseTicket,
    expected_peer: &eidetica::auth::crypto::PublicKey,
) -> Result<Account> {
    let account = member.fetch_account(account_ticket, expected_peer).await?;
    let path = account.auth_identity().expect("explicit Identity path").clone();
    local.map_key(member.key_id(), account.id(), path).await?;
    Ok(account)
}
```

The peer must support [peer protocol v3 passive reads](../internal/service.md#passive-delegated-reads) and be sharing the target. Both installations need Verified Identity history. After verifying the transfer, `fetch_account` opens the current local Account, which can include local changes beyond the peer's snapshot. Missing proof or incomplete history fails the pull. This call does not fetch other proof histories, switch to ordinary join, ask for Account approval, or turn on background replication. A locally verified replica may instead be opened with `member.open_account(&target_id)` using the same selected path.

The login's encrypted bundle already holds the key. The mapping stores the exact path in trusted installation-local metadata, not in the encrypted bundle or the replicated Account. Saving it does not change Auth or enable daemon sync for the target.

After an embedded or daemon restart, unlock the same local login. Reuse the saved mapping only if it matches the target, key and Identity you selected. If the mapping is missing or different, stop rather than using a reference or a direct key.

```rust,no_run
use eidetica::{ID, Instance, Result, AccountSession, account::AccountSigner,
    auth::{SigKey, crypto::PublicKey}, database::DatabaseKey};

async fn reopen_group(
    login: &AccountSession, instance: &Instance, service_url: Option<&str>,
    target: &ID, identity: &ID, key: &PublicKey,
) -> Result<Option<AccountSession>> {
    let Some(path) = login.key_mapping(key, target)? else {
        return Ok(None); // This key has no saved selection for this target.
    };
    if !matches!(&path, SigKey::Delegation { path: steps, hint }
        if steps.len() == 1 && &steps[0].tree == identity && hint.pubkey.as_ref() == Some(key))
    {
        return Ok(None); // Not the expected Identity and key; don't try another path.
    }
    let signer = AccountSigner::new(target.clone(),
        DatabaseKey::with_identity(login.get_signing_key(key)?, path));
    let access = match service_url {
        Some(url) => signer.connect(url).await?, // Same daemon, separate proof-only connection.
        None => instance.clone(),
    };
    Ok(Some(AccountSession::from_signer(&access, signer).await?))
}
```

The returned session opens exactly the target Account. Write access comes from effective Identity membership after the Account's bounds: a Write member can write data but cannot change Account Auth. No grant is added to the Account, and the daemon is not authorized to pull in the background. The embedded and connected cold-transfer/restart tests live in [`delegated_restart.rs`](https://github.com/arcuru/eidetica/blob/main/crates/lib/tests/it/account/linked_accounts_tests/delegated_restart.rs).

Current accepted Auth still controls access: a saved path is not an entitlement and cannot restore revoked membership. A write also needs applicable permission and proof for its own history; if a saved path no longer supplies the proof the verifier needs, explicitly reselect and verify it rather than falling back to another signer.

## Handle partial setup without creating duplicates

Run first-time setup through one designated writer. An existing alias or login name is an error, not permission to replace it. Genesis and login commit together. The Account reference is a separate write. `Error::created_database_id()` reports a known committed root on later failure.

For cancellable setup, use `prepare_owned_app` (or `prepare_account` for an ordinary new Account, `prepare_account_login` for an existing root). Save a clone of `intent()` before consuming the candidate once with `install_prepared`. The intent contains public coordinates, not the password, sealed bundle or private key. `AccountError::ProvisionOutcomeUnknown` carries that intent if an uncertain error is returned, but a dropped future returns no error. Ordinary callers should use `InstanceAdmin::create_account` instead of the former low-level `account::system_databases::create_account` helper. `create_account` returns the local login ID; `install_prepared` returns the matching intent.

After cancellation or a lost reply, use `ProvisionIntent::login` with the chosen password. For service mode, reconnect to the same daemon on a fresh connection. The intent checks the login ID, name, active status, root and key before building the session. A wrong password, locked login, mismatched intent or unavailable owner does not establish absence.

Before treating an absent login as definitive, stop submitters and await `Instance::drain_login_installations` successfully on the same local owner (or one of its clones). Connected Instances cannot drain the daemon, even after reconnecting. For service mode, stop submitters and wait for the daemon to shut down cleanly before restarting and checking again. Alternatively, reopen storage exclusively after the previous owner is gone. Never retry blindly or attribute a same-name login to your attempt without the expected coordinates. After a known commit with a publication or session failure, recover the existing login and refresh snapshots rather than creating another root.

After confirming the login, read the alias. If it already points to the expected root, nothing remains to do. If empty, repair it with `set_reference`; if different, stop. For an older orphan whose app key is unavailable, an authorized owner can grant a fresh key on the **existing root**, then register it. Do not create a replacement simply because a lookup failed.

## Unlink, forget, or revoke

| What you want to change            | Operation                                                                                                                                                    | What stays in place                                                                            |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------- |
| A portable name                    | `remove_reference(namespace, name)`                                                                                                                          | Target database, its Auth and local tracking                                                   |
| This login's tracked database list | `untrack_database(root)`                                                                                                                                     | Data and key mappings; other logins can still track the database                               |
| This login's Identity selection    | `forget_identity(name)`                                                                                                                                      | Portable link, membership, database preferences and existing handles                           |
| A key's grant                      | `revoke_auth_key` in a settings transaction on the target, or [`Identity::revoke_key`](identity_guide.md#change-or-revoke-membership) for an Identity member | Other direct or delegated grants, global access, already shared history and private-key copies |

Use a sufficiently strong Admin key to revoke. Revoke the grants on the relevant roots; there is no single operation that removes a device everywhere. Revocation affects causally later authority checks, not old history or every peer instantaneously. Logging out is not revocation.

For an independent public persona, use a separate Account, keys and proof chain rather than an owner delegation from your private Account. A private Account may reference that persona without changing its proofs or acquiring authority to sign for it. Public-only readers need not learn the private link, but readers of the organizing Account and an operator who sees both trees can correlate them. See the [privacy limits](../design/accounts.md#independent-personas) and [storage layout](../internal/account_credentials.md#linked-account-provisioning).
