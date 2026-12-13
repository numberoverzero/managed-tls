//! Automatic HTTPS for Rust services.

mod http;
mod tls;

use std::future::pending;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ::http::{Request, Response};
use anyhow::{Context, Result, bail, ensure};
use hyper::body::{Body, Incoming};
use managed_tls_core::{Config, accept};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tower::{BoxError, Service};

use http::Protocol;
use tls::Tls;

/// One site and one application. Only HTTPS requests reach the service.
pub struct Server {
    config: Arc<Config>,
    tls: Arc<Tls>,
    https: TcpListener,
    redirect: Option<TcpListener>,
}

impl Server {
    /// Take systemd's listening sockets for port 443 and optionally port 80.
    pub fn production(path: impl AsRef<Path>) -> Result<Self> {
        let config = Arc::new(Config::load(path.as_ref())?);
        // Inherited descriptors transfer ownership once per process.
        static TAKEN: AtomicBool = AtomicBool::new(false);
        ensure!(
            !TAKEN.swap(true, Ordering::Relaxed),
            "listeners already taken"
        );
        let mut https = None;
        let mut redirect = None;
        for (_, fd) in sd_listen_fds::get()? {
            let tcp = std::net::TcpListener::from(fd);
            let slot = match tcp.local_addr()?.port() {
                443 => &mut https,
                80 => &mut redirect,
                port => bail!("unexpected listener on {port}"),
            };
            ensure!(slot.is_none(), "duplicate listener");
            tcp.set_nonblocking(true)?;
            *slot = Some(TcpListener::from_std(tcp)?);
        }
        let https = https.context("expected a systemd listener on port 443")?;
        Ok(Self::new(config.clone(), config.socket(), https, redirect))
    }

    /// Bind https://localhost:8443 using the local certificate manager.
    pub async fn localhost() -> Result<Self> {
        let config = Arc::new(Config::localhost());
        let https = TcpListener::bind(("127.0.0.1", 8443)).await?;
        Ok(Self::new(config.clone(), config.socket(), https, None))
    }

    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn testing(config: Arc<Config>, socket: PathBuf, https: TcpListener) -> Self {
        Self::new(config, socket, https, None)
    }

    fn new(
        config: Arc<Config>,
        socket: PathBuf,
        https: TcpListener,
        redirect: Option<TcpListener>,
    ) -> Self {
        let tls = Arc::new(Tls::new(config.clone(), socket));
        Self {
            config,
            tls,
            https,
            redirect,
        }
    }

    /// Serve a Tower service on a multithreaded Tokio runtime. Drain on shutdown.
    pub async fn serve<S, B>(self, app: S, shutdown: impl Future<Output = ()>) -> Result<()>
    where
        S: Service<Request<Incoming>, Response = Response<B>> + Clone + Send + 'static,
        S::Future: Send + 'static,
        S::Error: Into<BoxError>,
        B: Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<BoxError>,
    {
        ensure!(
            tokio::runtime::Handle::current().runtime_flavor()
                == tokio::runtime::RuntimeFlavor::MultiThread,
            "TLS signing requires a multithreaded Tokio runtime"
        );
        let redirect = || async {
            match &self.redirect {
                Some(listener) => listener.accept().await,
                None => pending().await,
            }
        };
        let (stop, _) = watch::channel(());
        let mut connections = JoinSet::new();
        let handshakes = Arc::new(Semaphore::new(128));
        tokio::pin!(shutdown);
        loop {
            let ((tcp, _), secure) = tokio::select! {
                () = &mut shutdown => break,
                Some(_) = connections.join_next(), if !connections.is_empty() => continue,
                result = accept(|| self.https.accept()) => (result, true),
                result = accept(&redirect) => (result, false),
            };
            let tls = self.tls.clone();
            let config = self.config.clone();
            let app = app.clone();
            let mut stop = stop.subscribe();
            let handshakes = handshakes.clone();
            connections.spawn(async move {
                let shutdown = async move {
                    let _ = stop.changed().await;
                };
                if !secure {
                    let _ = http::serve(tcp, Protocol::Plain, config, app, shutdown).await;
                    return;
                }
                let Ok(permit) = handshakes.try_acquire() else {
                    return;
                };
                let Ok(Ok(Some(stream))) = timeout(Duration::from_secs(10), tls.accept(tcp)).await
                else {
                    return;
                };
                drop(permit);
                let protocol = Protocol::tls(stream.get_ref().1.alpn_protocol());
                let _ = http::serve(stream, protocol, config, app, shutdown).await;
            });
        }
        drop(stop);
        let _ = timeout(Duration::from_secs(30), async {
            while connections.join_next().await.is_some() {}
        })
        .await;
        Ok(())
    }
}
