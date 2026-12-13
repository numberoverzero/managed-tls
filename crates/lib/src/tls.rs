use std::io::{self, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use managed_tls_core::wire::{self, Select};
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{Error, ServerConfig, SignatureAlgorithm, SignatureScheme};
use socket2::{Domain, SockAddr, Socket, Type};
use tokio::net::TcpStream;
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
        let schemes = hello.signature_schemes().iter().copied().map(u16::from);
        let request = Select::encode(name, self.challenge, schemes).ok()?;
        tokio::task::block_in_place(|| self.select(&request)).ok()
    }
}

// Rustls calls the resolver and signer synchronously. Bound both waits.
impl Resolver {
    fn select(&self, request: &[u8]) -> io::Result<Arc<CertifiedKey>> {
        const WAIT: Duration = Duration::from_secs(3);
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        socket.connect_timeout(&SockAddr::unix(&self.socket)?, WAIT)?;
        socket.set_read_timeout(Some(WAIT))?;
        socket.set_write_timeout(Some(WAIT))?;
        let mut socket = UnixStream::from(socket);
        socket.write_all(request)?;
        let (scheme, chain) = wire::recv_chain(&mut BufReader::with_capacity(4096, &socket))?;
        let key = RemoteKey {
            socket: Arc::new(socket),
            scheme: scheme.into(),
        };
        let chain = chain.into_iter().map(Into::into).collect();
        Ok(Arc::new(CertifiedKey::new(chain, Arc::new(key))))
    }
}

#[derive(Clone, Debug)]
struct RemoteKey {
    socket: Arc<UnixStream>,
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
        tokio::task::block_in_place(|| {
            let mut socket = &*self.socket;
            socket.write_all(&wire::frame(message)?)?;
            wire::recv(&mut BufReader::with_capacity(512, socket))
        })
        .map_err(|e| Error::General(format!("TLS signing failed: {e}")))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}
