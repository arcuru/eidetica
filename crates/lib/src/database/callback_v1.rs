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
        drive_wakes(
            stream.initial().clone(),
            async || stream.next_snapshot().await,
            async |source| {
                let current = client.capture(key, self.root_id()).await?;
                callback(WriteWake { source, current }).await
            },
        )
        .await
    }
}

async fn drive_wakes(
    mut source: Source,
    mut next: impl AsyncFnMut() -> Result<Source, ReadError>,
    mut apply: impl AsyncFnMut(Source) -> Result<(), ReadError>,
) -> Result<(), ReadError> {
    loop {
        let mut pending = None;
        let mut applying = std::pin::pin!(apply(source));
        loop {
            tokio::select! {
                result = &mut applying => break result?,
                update = next() => pending = Some(update?),
            }
        }
        source = match pending {
            Some(latest) => latest,
            None => next().await?,
        };
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use futures_util::poll;
    use tokio::sync::{mpsc, oneshot};

    use super::*;
    use crate::{ID, Snapshot, state::ReadContext};

    #[tokio::test]
    async fn snapshot_watch_service_v1_coalesces_while_callback_is_parked() {
        let source = |tip| Source {
            producer: [0; 16],
            at: ReadContext::at(
                ID::from_bytes(b"database"),
                Snapshot::new(vec![ID::from_bytes([tip])]),
                ReadScope::Verified,
            ),
        };
        let (initial, intermediate, latest) = (source(0), source(1), source(2));
        let (updates, mut incoming) = mpsc::unbounded_channel();
        let (applied, mut callbacks) = mpsc::unbounded_channel();
        let (release, parked) = oneshot::channel();
        let mut first = Some(parked);
        let drained = Cell::new(0);
        let mut driver = std::pin::pin!(drive_wakes(
            initial.clone(),
            async || {
                let update = incoming.recv().await.ok_or(ReadError::Incomplete)?;
                drained.set(drained.get() + 1);
                Ok(update)
            },
            async |wake| {
                applied.send(wake).unwrap();
                if let Some(parked) = first.take() {
                    parked.await.unwrap();
                }
                Ok(())
            },
        ));

        assert!(poll!(driver.as_mut()).is_pending());
        assert_eq!(callbacks.try_recv().unwrap(), initial);
        updates.send(intermediate).unwrap();
        updates.send(latest.clone()).unwrap();
        // Drain both queued wakes before releasing the first callback.
        assert!(poll!(driver.as_mut()).is_pending());
        assert_eq!(drained.get(), 2);
        assert!(matches!(
            callbacks.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        release.send(()).unwrap();
        assert!(poll!(driver.as_mut()).is_pending());
        assert_eq!(callbacks.try_recv().unwrap(), latest);
        assert!(matches!(
            callbacks.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        updates.send(latest.clone()).unwrap();
        assert!(poll!(driver.as_mut()).is_pending());
        assert_eq!(callbacks.try_recv().unwrap(), latest);
    }
}
