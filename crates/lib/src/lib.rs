//! Automatic HTTPS for Rust services.

#![forbid(unsafe_code)]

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

fn listener(fd: std::os::fd::OwnedFd) -> Result<std::net::TcpListener> {
    let socket = socket2::Socket::from(fd);
    socket.set_cloexec(true)?;
    #[cfg(target_os = "linux")]
    ensure!(
        socket.is_listener()? && socket.protocol()? == Some(socket2::Protocol::TCP),
        "systemd must pass a listening TCP socket"
    );
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Serve one application over HTTPS.
pub struct Server {
    config: Arc<Config>,
    tls: Arc<Tls>,
    https: TcpListener,
    redirect: Option<TcpListener>,
}

impl Server {
    /// Use the sockets systemd opens on port 443 and optionally port 80.
    pub fn production(path: impl AsRef<Path>) -> Result<Self> {
        let config = Arc::new(Config::load(path.as_ref())?);
        // Only one server can own the inherited sockets.
        static TAKEN: AtomicBool = AtomicBool::new(false);
        ensure!(
            !TAKEN.swap(true, Ordering::Relaxed),
            "call Server::production only once"
        );
        let mut https = None;
        let mut redirect = None;
        for (_, fd) in sd_listen_fds::get()? {
            let tcp = listener(fd.into_std())?;
            let port = tcp.local_addr()?.port();
            let slot = match port {
                443 => &mut https,
                80 => &mut redirect,
                port => bail!("unexpected listener on {port}"),
            };
            ensure!(slot.is_none(), "duplicate listener on port {port}");
            *slot = Some(TcpListener::from_std(tcp)?);
        }
        let https = https.context("expected a systemd listener on port 443")?;
        Ok(Self::new(config.clone(), config.socket(), https, redirect))
    }

    /// Bind HTTPS on the IPv4 loopback interface using the local certificate manager.
    pub async fn localhost(port: u16) -> Result<Self> {
        ensure!(port != 0, "choose a nonzero localhost port");
        let config = Arc::new(Config::localhost());
        let https = TcpListener::bind(("127.0.0.1", port)).await?;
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
            let _ = tcp.set_nodelay(true);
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::AsRawFd;

    #[tokio::test]
    async fn localhost_requires_the_requested_port() -> Result<()> {
        let occupied = TcpListener::bind("127.0.0.1:0")?;
        let port = occupied.local_addr()?.port();
        assert!(Server::localhost(0).await.is_err());
        assert!(Server::localhost(port).await.is_err());
        Ok(())
    }

    #[test]
    fn require_a_listening_tcp_socket() -> Result<()> {
        let tcp = TcpListener::bind("127.0.0.1:0")?;
        let stream = TcpStream::connect(tcp.local_addr()?)?;
        let peer = stream.local_addr()?;
        assert!(listener(stream.into()).is_err());
        assert!(listener(UdpSocket::bind("127.0.0.1:0")?.into()).is_err());
        assert_eq!(listener(tcp.into())?.accept()?.0.peer_addr()?, peer);
        Ok(())
    }

    #[test]
    fn child_processes_do_not_inherit_listeners() -> Result<()> {
        let tcp = TcpListener::bind("127.0.0.1:0")?;
        socket2::SockRef::from(&tcp).set_cloexec(false)?;
        let tcp = listener(tcp.into())?;
        let path = format!("/proc/self/fd/{}", tcp.as_raw_fd());
        let output = std::process::Command::new("readlink").arg(&path).output()?;
        assert_ne!(
            output.stdout.trim_ascii(),
            std::fs::read_link(path)?.as_os_str().as_encoded_bytes()
        );
        Ok(())
    }
}
