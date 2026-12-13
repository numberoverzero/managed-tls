use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use managed_tls_core::wire::{self, Select, Selected};
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{Error, ServerConfig, SignatureAlgorithm, SignatureScheme};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

use crate::Config;

const ACME: &[u8] = b"acme-tls/1";

pub struct Tls {
    web: Arc<ServerConfig>,
    proof: Arc<ServerConfig>,
}

impl Tls {
    pub fn new(config: Arc<Config>, socket: PathBuf) -> Self {
        let build = |challenge| {
            let resolver = Resolver {
                config: config.clone(),
                socket: socket.clone(),
                challenge,
            };
            let mut tls = ServerConfig::builder_with_provider(
                rustls::crypto::aws_lc_rs::default_provider().into(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
            tls.alpn_protocols = if challenge {
                vec![ACME.to_vec()]
            } else {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            };
            Arc::new(tls)
        };
        Self {
            web: build(false),
            proof: build(true),
        }
    }

    pub async fn accept(&self, tcp: TcpStream) -> io::Result<Option<TlsStream<TcpStream>>> {
        let start = LazyConfigAcceptor::new(Acceptor::default(), tcp).await?;
        let proof = start
            .client_hello()
            .alpn()
            .is_some_and(|mut p| p.next() == Some(ACME) && p.next().is_none());
        if proof {
            start.into_stream(self.proof.clone()).await?;
            return Ok(None);
        }
        start.into_stream(self.web.clone()).await.map(Some)
    }
}

#[derive(Debug)]
struct Resolver {
    config: Arc<Config>,
    socket: PathBuf,
    challenge: bool,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = match hello.server_name() {
            Some(name) if self.config.canonical(name).is_some() => name,
            None if !self.challenge => &self.config.domains[0],
            _ => return None,
        };
        let select = Select {
            name: name.to_ascii_lowercase(),
            challenge: self.challenge,
            schemes: hello
                .signature_schemes()
                .iter()
                .copied()
                .map(u16::from)
                .collect(),
        };
        let (socket, selected) = exchange(async {
            let mut socket = UnixStream::connect(&self.socket).await?;
            wire::send(&mut socket, &select).await?;
            let selected: Selected = wire::recv(&mut socket).await?;
            Ok((socket, selected))
        })
        .ok()?;
        let key = RemoteKey {
            socket: Arc::new(Mutex::new(socket)),
            scheme: selected.scheme.into(),
        };
        let chain = selected.chain.into_iter().map(Into::into).collect();
        Some(Arc::new(CertifiedKey::new(chain, Arc::new(key))))
    }
}

// Rustls calls the resolver and signer synchronously, including on a HelloRetryRequest.
fn exchange<T>(operation: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current()
            .block_on(async { timeout(Duration::from_secs(3), operation).await? })
    })
}

#[derive(Clone, Debug)]
struct RemoteKey {
    socket: Arc<Mutex<UnixStream>>,
    scheme: SignatureScheme,
}

impl SigningKey for RemoteKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.scheme)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.scheme {
            SignatureScheme::ECDSA_NISTP384_SHA384 => SignatureAlgorithm::ECDSA,
            _ => SignatureAlgorithm::RSA,
        }
    }
}

impl Signer for RemoteKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        exchange(async {
            let mut socket = self.socket.lock().await;
            wire::send(&mut socket, &message).await?;
            wire::recv(&mut socket).await
        })
        .map_err(|e| Error::General(format!("TLS signing failed: {e}")))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}
