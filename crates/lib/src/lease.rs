//! Advisory, in-memory leases accessed through [`Database::local_lease`].
//!
//! Only handles on the same live embedded [`Instance`] or clients of the same
//! daemon share lease state. It is not replicated, even for the same database
//! root. Leases do not fence database writes or external effects. There is no
//! persistence, TTL, renewal, fairness or automatic reacquisition after loss.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;

use crate::{Database, Instance, Result, WeakInstance, entry::ID};
#[cfg(all(unix, feature = "service"))]
use crate::{auth::SigKey, service::client::WeakRemoteConnection};

/// Maximum UTF-8 byte length of an opaque lease name (also enforced on the wire).
pub const MAX_LEASE_NAME_BYTES: usize = 256;

/// The cooperative holder, not a grant token or an external authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LeaseOwner {
    /// The Instance's one implicit embedded client.
    Embedded,
    /// One authenticated connection, independent of its username.
    Connection(Uuid),
}

/// Live observation only. Neither the holder nor generation proves ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseStatus {
    /// Current cooperative holder, if any.
    pub holder: Option<LeaseOwner>,
    /// Orders observations within a watch. May reset once the key has no grant
    /// or watches; not a durable fencing term.
    pub generation: u64,
}

/// Result of a non-blocking acquisition.
#[derive(Debug)]
pub enum LeaseAcquire {
    /// The only current grant for this key.
    Granted(LeaseGuard),
    /// Another client holds the key.
    Held(LeaseStatus),
    /// This client already holds it; no second independently releasable guard.
    AlreadyHeld(LeaseStatus),
}

/// Wire acquisition result. Grant IDs are opaque, random and owner-only.
#[doc(hidden)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LeaseAcquireResponse {
    Granted { grant_id: Uuid },
    Held(LeaseStatus),
    AlreadyHeld(LeaseStatus),
}

/// Handle to one `(database root, opaque name)` lease.
#[derive(Debug, Clone)]
pub struct Lease {
    instance: WeakInstance,
    pub(crate) key: LeaseKey,
    #[cfg(all(unix, feature = "service"))]
    remote: Option<(WeakRemoteConnection, Option<SigKey>)>,
}

impl Lease {
    pub(crate) fn new(database: &Database, name: String) -> Self {
        Self {
            instance: database.weak_instance(),
            key: LeaseKey {
                root: database.root_id().clone(),
                name,
            },
            #[cfg(all(unix, feature = "service"))]
            remote: database
                .ops()
                .remote_connection()
                .map(|conn| (conn.downgrade(), database.ops().remote_bound_identity())),
        }
    }

    fn instance(&self) -> Result<Instance> {
        validate_name(&self.key.name)?;
        self.instance
            .upgrade()
            .ok_or_else(|| crate::instance::InstanceError::InstanceDropped.into())
    }

    /// Observe current daemon-local state. Read permission is required remotely.
    pub async fn status(&self) -> Result<LeaseStatus> {
        let instance = self.instance()?;
        #[cfg(all(unix, feature = "service"))]
        if let Some((conn, identity)) = &self.remote {
            return conn
                .upgrade()?
                .lease_status(&self.key, identity.clone())
                .await;
        }
        require_database(&instance, &self.key.root).await?;
        Ok(instance.lease_registry().status(&self.key))
    }

    /// Atomically try once. Remote clients require Write permission.
    pub async fn try_acquire(&self) -> Result<LeaseAcquire> {
        let instance = self.instance()?;
        #[cfg(all(unix, feature = "service"))]
        if let Some((conn, identity)) = &self.remote {
            let conn = conn.upgrade()?;
            let response = conn.lease_acquire(&self.key, identity.clone()).await?;
            let loss = conn.lease_loss_receiver();
            return Ok(self.acquisition(&instance, response, Some(loss)));
        }
        require_database(&instance, &self.key.root).await?;
        let (response, loss) = instance
            .lease_registry()
            .acquire(&self.key, LeaseOwner::Embedded);
        Ok(self.acquisition(&instance, response, loss))
    }

    fn acquisition(
        &self,
        instance: &Instance,
        response: LeaseAcquireResponse,
        loss: Option<watch::Receiver<bool>>,
    ) -> LeaseAcquire {
        match response {
            LeaseAcquireResponse::Granted { grant_id } => LeaseAcquire::Granted(LeaseGuard {
                lease: Box::new(self.clone()),
                grant_id,
                loss: loss.expect("granted acquisitions have a loss receiver"),
                instance_lifetime: instance.lease_registry().lifetime.subscribe(),
                active: true,
                #[cfg(all(unix, feature = "service"))]
                cleanup: self
                    .remote
                    .as_ref()
                    .and_then(|(conn, _)| conn.upgrade().ok())
                    .map(|conn| conn.lease_cleanup_on_drop(self.key.clone(), None, Some(grant_id))),
            }),
            LeaseAcquireResponse::Held(status) => LeaseAcquire::Held(status),
            LeaseAcquireResponse::AlreadyHeld(status) => LeaseAcquire::AlreadyHeld(status),
        }
    }

    /// Subscribe and obtain initial status in the same registry critical section.
    /// Dropping the watch unregisters it (best-effort over a live socket).
    pub async fn watch(&self) -> Result<LeaseWatch> {
        let instance = self.instance()?;
        let id = Uuid::new_v4();
        let (tx, rx) = watch::channel(None);
        // Construct cleanup before the first wire await, including cancellation.
        #[allow(unused_mut)]
        let mut watcher = LeaseWatch {
            lease: self.clone(),
            id,
            rx,
            instance_lifetime: instance.lease_registry().lifetime.subscribe(),
            #[cfg(all(unix, feature = "service"))]
            cleanup: None,
        };
        #[cfg(all(unix, feature = "service"))]
        if let Some((conn, identity)) = &self.remote {
            let conn = conn.upgrade()?;
            watcher.cleanup = Some(conn.lease_cleanup_on_drop(self.key.clone(), Some(id), None));
            conn.lease_watch(&self.key, identity.clone(), id, tx)
                .await?;
            watcher.rx.borrow_and_update();
            return Ok(watcher);
        }
        require_database(&instance, &self.key.root).await?;
        instance.lease_registry().watch(
            &self.key,
            LeaseOwner::Embedded,
            id,
            Arc::new(move |status| {
                tx.send_replace(Some(status));
            }),
        );
        watcher.rx.borrow_and_update();
        Ok(watcher)
    }

    /// Subscribe, try, and retry on changes on the client. Contenders race;
    /// this never blocks the daemon's per-connection dispatch loop.
    ///
    /// Returns an `AlreadyExists` I/O error if this client still holds the
    /// lease, including if a remote guard's drop-triggered release is pending.
    /// Await [`LeaseGuard::release`] before reacquiring on the same connection.
    pub async fn wait_acquire(&self) -> Result<LeaseGuard> {
        let mut watcher = self.watch().await?;
        loop {
            match self.try_acquire().await? {
                LeaseAcquire::Granted(guard) => return Ok(guard),
                LeaseAcquire::AlreadyHeld(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "this client already holds the lease",
                    )
                    .into());
                }
                LeaseAcquire::Held(_) => {
                    tracing::trace!(name: "lease_contended", "waiting for a local lease change");
                    watcher.changed().await?;
                }
            }
        }
    }

    fn release_embedded(&self, grant_id: Uuid) -> Result<()> {
        let instance = self.instance()?;
        if instance
            .lease_registry()
            .release(&self.key, LeaseOwner::Embedded, grant_id)
        {
            Ok(())
        } else {
            Err(invalid_grant())
        }
    }
}

/// A grant-specific advisory owner guard. Not cloneable.
///
/// Stop side-effecting work when [`Self::lost`] resolves or [`Self::is_lost`]
/// becomes true. Remote Drop is best-effort, not a synchronous wire release;
/// call [`Self::release`] to await acknowledgment. Connection cleanup is the
/// authoritative fallback. A stalled but connected holder is never evicted.
#[must_use = "dropping the guard releases the advisory lease"]
pub struct LeaseGuard {
    lease: Box<Lease>,
    grant_id: Uuid,
    loss: watch::Receiver<bool>,
    instance_lifetime: watch::Receiver<()>,
    active: bool,
    #[cfg(all(unix, feature = "service"))]
    cleanup: Option<Box<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for LeaseGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseGuard")
            .field("key", &self.lease.key)
            .field("lost", &self.is_lost())
            .finish_non_exhaustive()
    }
}

impl LeaseGuard {
    /// Whether this guard was released, its Instance vanished, or transport died.
    pub fn is_lost(&self) -> bool {
        !self.active
            || self.lease.instance.upgrade().is_none()
            || *self.loss.borrow()
            || self.loss.has_changed().is_err()
    }

    /// Wait for release, Instance teardown, or transport loss.
    /// This does not renew, reconnect or reacquire the lease.
    pub async fn lost(&mut self) {
        while !self.is_lost() {
            tokio::select! {
                _ = self.instance_lifetime.changed() => return,
                _ = self.loss.changed() => {}
            }
        }
    }

    /// Release this exact grant and await acknowledgment. A revoked database
    /// permission does not prevent the owning connection from releasing it.
    pub async fn release(mut self) -> Result<()> {
        #[cfg(all(unix, feature = "service"))]
        if let Some((conn, _)) = &self.lease.remote {
            let _instance = self.lease.instance()?;
            let conn = conn.upgrade()?;
            // Transfer cancellation cleanup to the explicit request before
            // its first await so the reader can claim a rejected release.
            self.active = false;
            return conn.lease_release(&self.lease.key, self.grant_id).await;
        }
        self.lease.release_embedded(self.grant_id)?;
        self.active = false;
        Ok(())
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        #[cfg(all(unix, feature = "service"))]
        if let Some(cleanup) = &self.cleanup {
            cleanup();
            return;
        }
        let Some(instance) = self.lease.instance.upgrade() else {
            return;
        };
        instance
            .lease_registry()
            .release(&self.lease.key, LeaseOwner::Embedded, self.grant_id);
    }
}

/// A coalescing observation stream. Initial state and changes are reconciled by
/// generation, not by response/notification arrival order. No event is authority.
#[must_use = "dropping a lease watch unregisters it"]
pub struct LeaseWatch {
    lease: Lease,
    id: Uuid,
    rx: watch::Receiver<Option<LeaseStatus>>,
    instance_lifetime: watch::Receiver<()>,
    #[cfg(all(unix, feature = "service"))]
    cleanup: Option<Box<dyn Fn() + Send + Sync>>,
}

impl LeaseWatch {
    /// Latest observed status; it can be stale and never proves ownership.
    pub fn status(&self) -> LeaseStatus {
        self.rx
            .borrow()
            .clone()
            .expect("watch returns only after initial status")
    }

    /// Await a change. Connection or Instance loss returns an error, not a free
    /// status that might incorrectly be interpreted as an ownership grant.
    pub async fn changed(&mut self) -> Result<LeaseStatus> {
        if self.rx.has_changed().is_err() {
            return Err(connection_lost());
        }
        tokio::select! {
            _ = self.instance_lifetime.changed() => return Err(connection_lost()),
            result = self.rx.changed() => result.map_err(|_| connection_lost())?,
        }
        if self.lease.instance.upgrade().is_none() || self.rx.has_changed().is_err() {
            return Err(connection_lost());
        }
        Ok(self
            .rx
            .borrow_and_update()
            .clone()
            .expect("initialized lease watch"))
    }
}

impl Drop for LeaseWatch {
    fn drop(&mut self) {
        #[cfg(all(unix, feature = "service"))]
        if let Some(cleanup) = &self.cleanup {
            cleanup();
            return;
        }
        let Some(instance) = self.lease.instance.upgrade() else {
            return;
        };
        instance
            .lease_registry()
            .unwatch(&self.lease.key, LeaseOwner::Embedded, self.id);
    }
}

pub(crate) fn validate_name(name: &str) -> Result<()> {
    if name.len() > MAX_LEASE_NAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "lease name exceeds 256 bytes",
        )
        .into());
    }
    Ok(())
}

pub(crate) async fn is_database_root(instance: &Instance, root: &ID) -> bool {
    // A nonempty snapshot alone can include a non-root entry queried by its own ID.
    instance
        .backend()
        .get(root)
        .await
        .is_ok_and(|entry| entry.is_root())
}

async fn require_database(instance: &Instance, root: &ID) -> Result<()> {
    if !is_database_root(instance, root).await || !instance.has_database(root).await {
        return Err(crate::instance::InstanceError::DatabaseNotFound {
            name: root.to_string(),
        }
        .into());
    }
    Ok(())
}

pub(crate) fn invalid_grant() -> crate::Error {
    crate::auth::AuthError::PermissionDenied {
        reason: "lease grant or watch does not belong to this connection".into(),
    }
    .into()
}

fn connection_lost() -> crate::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "lease observation connection lost",
    )
    .into()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct LeaseKey {
    pub(crate) root: ID,
    pub(crate) name: String,
}

struct Grant {
    id: Uuid,
    owner: LeaseOwner,
    loss: watch::Sender<bool>,
}

type WatchSender = Arc<dyn Fn(LeaseStatus) + Send + Sync>;

#[derive(Default)]
struct State {
    generation: u64,
    grant: Option<Grant>,
    // Internal nonblocking sends only, never a user callback or an await.
    watchers: HashMap<LeaseOwner, HashMap<Uuid, WatchSender>>,
}

impl State {
    fn is_empty(&self) -> bool {
        self.grant.is_none() && self.watchers.is_empty()
    }

    fn status(&self) -> LeaseStatus {
        LeaseStatus {
            holder: self.grant.as_ref().map(|g| g.owner),
            generation: self.generation,
        }
    }

    fn changed(&mut self) {
        self.generation += 1;
        let status = self.status();
        for send in self.watchers.values().flat_map(HashMap::values) {
            send(status.clone());
        }
    }

    fn release(&mut self) {
        if let Some(grant) = self.grant.take() {
            grant.loss.send_replace(true);
        }
        self.changed();
    }
}

#[derive(Default)]
struct RegistryState {
    leases: HashMap<LeaseKey, State>,
    // Index each key once per owner, regardless of the number of watch IDs.
    keys_by_owner: HashMap<LeaseOwner, HashSet<LeaseKey>>,
}

impl RegistryState {
    fn track(&mut self, owner: LeaseOwner, key: &LeaseKey) {
        self.keys_by_owner
            .entry(owner)
            .or_default()
            .insert(key.clone());
    }

    fn prune(&mut self, owner: LeaseOwner, key: &LeaseKey) {
        let state = &self.leases[key];
        if !state.watchers.contains_key(&owner)
            && !state
                .grant
                .as_ref()
                .is_some_and(|grant| grant.owner == owner)
            && let Some(keys) = self.keys_by_owner.get_mut(&owner)
        {
            keys.remove(key);
            if keys.is_empty() {
                self.keys_by_owner.remove(&owner);
            }
        }
        if state.is_empty() {
            self.leases.remove(key);
        }
    }
}

/// One registry per shared Instance. All transitions and watch registration are
/// synchronous under this lock; no CRDT data or per-tree write locks participate.
#[derive(Default)]
pub(crate) struct LeaseRegistry {
    states: Mutex<RegistryState>,
    // Only the Instance owns this sender. Closing it wakes SDK waiters even
    // when a surviving Database keeps their transport alive.
    lifetime: watch::Sender<()>,
}

impl LeaseRegistry {
    fn lock(&self) -> std::sync::MutexGuard<'_, RegistryState> {
        self.states.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn status(&self, key: &LeaseKey) -> LeaseStatus {
        self.lock()
            .leases
            .get(key)
            .map(State::status)
            .unwrap_or(LeaseStatus {
                holder: None,
                generation: 0,
            })
    }

    pub(crate) fn acquire(
        &self,
        key: &LeaseKey,
        owner: LeaseOwner,
    ) -> (LeaseAcquireResponse, Option<watch::Receiver<bool>>) {
        let mut registry = self.lock();
        let state = registry.leases.entry(key.clone()).or_default();
        if let Some(grant) = &state.grant {
            return (
                if grant.owner == owner {
                    LeaseAcquireResponse::AlreadyHeld(state.status())
                } else {
                    LeaseAcquireResponse::Held(state.status())
                },
                None,
            );
        }
        let id = Uuid::new_v4();
        let (loss, rx) = watch::channel(false);
        state.grant = Some(Grant { id, owner, loss });
        state.changed();
        registry.track(owner, key);
        (LeaseAcquireResponse::Granted { grant_id: id }, Some(rx))
    }

    pub(crate) fn release(&self, key: &LeaseKey, owner: LeaseOwner, id: Uuid) -> bool {
        let mut registry = self.lock();
        let Some(state) = registry.leases.get_mut(key) else {
            return false;
        };
        if !state
            .grant
            .as_ref()
            .is_some_and(|g| g.owner == owner && g.id == id)
        {
            return false;
        }
        state.release();
        registry.prune(owner, key);
        true
    }

    pub(crate) fn watch(
        &self,
        key: &LeaseKey,
        owner: LeaseOwner,
        id: Uuid,
        send: WatchSender,
    ) -> LeaseStatus {
        let mut registry = self.lock();
        let state = registry.leases.entry(key.clone()).or_default();
        let status = state.status();
        let send = state
            .watchers
            .entry(owner)
            .or_default()
            .entry(id)
            .or_insert(send);
        send(status.clone());
        registry.track(owner, key);
        status
    }

    pub(crate) fn unwatch(&self, key: &LeaseKey, owner: LeaseOwner, id: Uuid) -> bool {
        let mut registry = self.lock();
        let Some(state) = registry.leases.get_mut(key) else {
            return false;
        };
        let Some(watches) = state.watchers.get_mut(&owner) else {
            return false;
        };
        if watches.remove(&id).is_none() {
            return false;
        }
        if watches.is_empty() {
            state.watchers.remove(&owner);
        }
        registry.prune(owner, key);
        true
    }

    #[cfg(all(unix, feature = "service"))]
    pub(crate) fn disconnect(&self, owner: LeaseOwner) {
        let mut registry = self.lock();
        let Some(keys) = registry.keys_by_owner.remove(&owner) else {
            return;
        };
        for key in keys {
            let state = registry.leases.get_mut(&key).expect("indexed lease key");
            state.watchers.remove(&owner);
            if state.grant.as_ref().is_some_and(|g| g.owner == owner) {
                state.release();
            }
            if state.is_empty() {
                registry.leases.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_lease_registry_watch_coalesces_transitions_and_cleans_disconnect() {
        let registry = LeaseRegistry::default();
        let key = LeaseKey {
            root: ID::from_bytes("db"),
            name: "runtime".into(),
        };
        let owner = LeaseOwner::Connection(Uuid::new_v4());
        let standby = LeaseOwner::Connection(Uuid::new_v4());
        let (tx, mut rx) = watch::channel(None);
        let id = Uuid::new_v4();
        let initial = registry.watch(
            &key,
            standby,
            id,
            Arc::new(move |status| {
                tx.send_replace(Some(status));
            }),
        );
        assert_eq!(initial.generation, 0);
        rx.borrow_and_update();
        let (LeaseAcquireResponse::Granted { grant_id }, _) = registry.acquire(&key, owner) else {
            panic!("missing grant");
        };
        assert!(registry.release(&key, owner, grant_id));
        let (_, loss) = registry.acquire(&key, owner);
        // Release and reacquire before the observer polls still cause a wakeup
        // with the latest state, not a promise that the observer owns anything.
        rx.changed().await.unwrap();
        assert_eq!(rx.borrow_and_update().as_ref().unwrap().generation, 3);
        assert_eq!(rx.borrow().as_ref().unwrap().holder, Some(owner));
        #[cfg(all(unix, feature = "service"))]
        {
            let other_key = LeaseKey {
                name: "other".into(),
                ..key.clone()
            };
            let (LeaseAcquireResponse::Granted { grant_id }, _) =
                registry.acquire(&other_key, standby)
            else {
                panic!("missing unrelated grant");
            };
            let extra_watch = Uuid::new_v4();
            registry.watch(&key, owner, extra_watch, Arc::new(|_| {}));
            let surviving_watch = Uuid::new_v4();
            registry.watch(&key, owner, surviving_watch, Arc::new(|_| {}));
            assert!(registry.unwatch(&key, owner, extra_watch));
            registry.disconnect(owner);
            let mut loss = loss.unwrap();
            loss.changed().await.unwrap();
            assert!(*loss.borrow());
            assert_eq!(registry.status(&key).holder, None);
            assert!(!registry.unwatch(&key, owner, surviving_watch));
            assert!(!registry.lock().keys_by_owner.contains_key(&owner));
            rx.changed().await.unwrap();
            assert_eq!(rx.borrow_and_update().as_ref().unwrap().holder, None);
            assert_eq!(registry.status(&other_key).holder, Some(standby));
            assert!(registry.release(&other_key, standby, grant_id));
            assert!(!registry.lock().keys_by_owner[&standby].contains(&other_key));
            registry.disconnect(standby);
            let state = registry.lock();
            assert!(state.leases.is_empty());
            assert!(state.keys_by_owner.is_empty());
            assert!(rx.has_changed().is_err());
        }
        #[cfg(not(all(unix, feature = "service")))]
        let _ = loss;
    }

    #[tokio::test]
    async fn test_lease_watch_drop_unregisters_embedded() {
        let (instance, user) =
            Instance::connect_or_create("memory://", crate::NewAccount::passwordless("admin"))
                .await
                .unwrap();
        let mut user = user.unwrap();
        let key = user.get_default_key().unwrap();
        let db = user
            .create_database(crate::crdt::Doc::new(), &key)
            .await
            .unwrap();
        let lease = db.local_lease("runtime");
        let watcher = lease.watch().await.unwrap();
        assert_eq!(
            instance.lease_registry().lock().leases[&lease.key].watchers[&LeaseOwner::Embedded]
                .len(),
            1
        );
        drop(watcher);
        let state = instance.lease_registry().lock();
        assert!(state.leases.is_empty());
        assert!(state.keys_by_owner.is_empty());
    }

    #[test]
    fn test_lease_registry_release_prunes_unwatched_keys() {
        let registry = LeaseRegistry::default();
        let key = LeaseKey {
            root: ID::from_bytes("db"),
            name: "runtime".into(),
        };
        let owner = LeaseOwner::Embedded;
        let (LeaseAcquireResponse::Granted { grant_id }, _) = registry.acquire(&key, owner) else {
            panic!("missing grant");
        };
        assert!(registry.release(&key, owner, grant_id));
        let state = registry.lock();
        assert!(state.leases.is_empty());
        assert!(state.keys_by_owner.is_empty());
    }
}
