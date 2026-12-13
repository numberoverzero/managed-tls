use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use anyhow::Result;
use http::Response;
use http_body_util::Full;
use hyper::body::Bytes;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use tokio::net::{TcpListener, UnixListener};

use super::{Config, Keys, Kind, acme, sign};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run scripts/test-acme.sh"]
async fn issue_and_rotate_while_serving() -> Result<()> {
    let pebble = PathBuf::from(std::env::var("PEBBLE_DIR")?);
    let state = tempfile::tempdir()?;
    let config = Arc::new(Config {
        domains: vec!["managed.test".into()],
        email: "admin@managed.test".into(),
        redirect_www: true,
        state: state.path().to_owned(),
    });
    let keys = Arc::new(Keys::default());
    let socket = state.path().join("sign.sock");
    let listener = UnixListener::bind(&socket)?;
    tokio::spawn(sign::serve(listener, keys.clone(), config.clone()));

    let https = TcpListener::bind("127.0.0.1:5001").await?;
    let server = managed_tls::Server::testing(config.clone(), socket, https);
    let app = tower::service_fn(|_| async {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
    });
    tokio::spawn(server.serve(app, std::future::pending()));

    let connect = async || {
        let builder = instant_acme::Account::builder_with_root(pebble.join("ca.pem"))?;
        acme::account(&config, builder, "https://127.0.0.1:14000/dir").await
    };
    let account = connect().await?;
    let mut session = Some(account.clone());
    let mut previous = None;
    for kind in [Kind::Ec, Kind::Rsa, Kind::Ec] {
        let identity = super::issue(&config, &keys, kind, &mut session).await?;
        let issued = identity.key.clone();
        keys.install(kind, identity);

        let leaf = request(&pebble.join("root.pem"), kind)?;
        assert_eq!(&leaf, issued.end_entity_cert()?);
        if matches!(kind, Kind::Ec) {
            assert_ne!(previous.as_ref(), Some(&leaf));
            previous = Some(leaf);
        }
    }
    assert_eq!(connect().await?.id(), account.id());
    Ok(())
}

fn request(root: &Path, kind: Kind) -> Result<CertificateDer<'static>> {
    let mut curl = Command::new("curl");
    curl.args(["-q", "-fsS", "--noproxy", "*", "--max-time", "5"])
        .args(["--connect-to", "managed.test:443:127.0.0.1:5001"])
        .args(["-w", "%{http_version}\n%{certs}", "--cacert"])
        .arg(root);
    let expected = match kind {
        Kind::Ec => {
            curl.args(["--http2", "--tlsv1.3"]);
            "ok2\n"
        }
        Kind::Rsa => {
            curl.args(["--http1.1", "--tls-max", "1.2"])
                .args(["--ciphers", "ECDHE-RSA-AES128-GCM-SHA256"]);
            "ok1.1\n"
        }
    };
    let output = curl.arg("https://managed.test/").output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.starts_with(expected.as_bytes()));
    Ok(CertificateDer::from_pem_slice(&output.stdout)?)
}
