use std::convert::Infallible;
use std::sync::Arc;

use anyhow::Result;
use http::Response;
use http_body_util::Full;
use hyper::body::Bytes;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, NamedGroup, RootCertStore, client::Resumption};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio_rustls::{TlsConnector, client::TlsStream};

use super::{Config, Keys, localhost, sign};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn established_https_survives_signer_shutdown() -> Result<()> {
    let state = tempfile::tempdir()?;
    let config = Arc::new(Config {
        state: state.path().to_owned(),
        ..Config::localhost()
    });
    let keys = Arc::new(Keys::default());
    localhost(&config, &keys)?;
    let socket = UnixListener::bind(config.socket())?;
    let signer = tokio::spawn(sign::serve(socket, keys, config.clone()));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = managed_tls::Server::testing(config.clone(), config.socket(), listener);
    let app = tower::service_fn(|_| async {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
    });
    tokio::spawn(server.serve(app, std::future::pending()));

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(
        config.state.join("localhost.pem"),
    )?)?;
    let mut client =
        ClientConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    client.resumption = Resumption::disabled();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client));
    let name = ServerName::try_from("localhost")?;
    let tcp = TcpStream::connect(address).await?;
    let mut tls = connector.connect(name.clone(), tcp).await?;
    let group = tls.get_ref().1.negotiated_key_exchange_group().unwrap();
    assert_eq!(group.name(), NamedGroup::X25519MLKEM768);
    request(&mut tls).await?;

    signer.abort();
    assert!(signer.await.unwrap_err().is_cancelled());
    request(&mut tls).await?;
    let tcp = TcpStream::connect(address).await?;
    assert!(connector.connect(name, tcp).await.is_err());
    Ok(())
}

async fn request(tls: &mut TlsStream<TcpStream>) -> Result<()> {
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut reader = BufReader::new(tls);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    assert!(line.starts_with("HTTP/1.1 200 "));
    while line != "\r\n" {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await?, 0);
    }
    let mut body = [0; 2];
    reader.read_exact(&mut body).await?;
    assert_eq!(&body, b"ok");
    Ok(())
}
