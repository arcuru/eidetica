use std::future::Future;

use super::Database;
use crate::{
    service::read_v1::{ReadClient, ReadError, Source},
    state::ReadScope,
};

/// One selected watch notification and the separate Verified capture it triggered.
pub struct WriteWake {
    source: Source,
    current: Source,
}

impl WriteWake {
    /// Diagnostic only: the initial or latest pending selected frontier.
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// Fresh, independently authorized Verified root boundary. Not an acknowledgement.
    pub fn current(&self) -> &Source {
        &self.current
    }
}

impl Database {
    /// Drive a sequential callback over the supplied trusted v1 endpoint.
    /// Requires a keyed handle; never substitutes the connection's login signer.
    /// The selected initial wake comes first. While capturing or processing, only
    /// the latest subsequent wake is retained, even if equal to the previous one.
    ///
    /// Poll until failure or drop to cancel. Stream loss also cancels in-flight
    /// processing, so make callbacks cancellation-safe. Errors stop this driver;
    /// explicitly resubscribe and reconcile from your last successful apply.
    pub async fn on_write_v1<F, Fut>(
        &self,
        client: &ReadClient,
        mut callback: F,
    ) -> Result<(), ReadError>
    where
        F: FnMut(WriteWake) -> Fut,
        Fut: Future<Output = Result<(), ReadError>>,
    {
        let key = self.key.as_ref().ok_or(ReadError::Denied)?;
        // with_key changes the write key but not a connected handle's read authority.
        if let Some(conn) = self.ops().remote_connection()
            && (!conn.has_signer(&key.public_key())
                || self.ops().remote_identity() != *key.identity())
        {
            return Err(ReadError::Denied);
        }
        let scope = if self.includes_unverified() {
            ReadScope::AllowUnverified
        } else {
            ReadScope::Verified
        };
        let mut stream = client.watch_snapshot(key, self.root_id(), scope).await?;
        let mut source = stream.initial().clone();
        loop {
            let mut pending = None;
            let mut apply = std::pin::pin!(async {
                let current = client.capture(key, self.root_id()).await?;
                callback(WriteWake { source, current }).await
            });
            loop {
                tokio::select! {
                    result = &mut apply => break result?,
                    next = stream.next_snapshot() => pending = Some(next?),
                }
            }
            source = match pending {
                Some(latest) => latest,
                None => stream.next_snapshot().await?,
            };
        }
    }
}
