#![forbid(unsafe_code)]

mod acme;
#[cfg(target_os = "linux")]
mod install;
#[cfg(test)]
mod local;
#[cfg(test)]
mod pebble;
mod sign;
mod state;

use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use instant_acme::Account;
use managed_tls_core::Config;
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{Instant, sleep, timeout};

use sign::Keys;
use state::{Kind, write_private};

/// Run the certificate manager CLI as a standalone process.
pub fn run() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let usage = "usage: managed-tls-manager <config path | localhost | install SERVICE>";
    let path = args.next().context(usage)?;
    #[cfg(target_os = "linux")]
    if path == "install" {
        let app = args.next().context(usage)?;
        ensure!(args.next().is_none(), usage);
        return install::install(app.to_str().context(usage)?);
    }
    ensure!(args.next().is_none(), usage);
    let config = if path == "localhost" {
        Config::localhost()
    } else {
        Config::load(Path::new(&path))?
    };
    serve(Arc::new(config))
}

#[tokio::main]
async fn serve(config: Arc<Config>) -> Result<()> {
    let _lock = state::open(&config)?;
    let keys = Arc::new(Keys::default());
    if config.is_local() {
        localhost(&config, &keys)?;
    } else {
        for kind in [Kind::Ec, Kind::Rsa] {
            match kind.load(&config) {
                Ok(Some(identity)) => keys.install(kind, identity),
                Ok(None) => {}
                Err(e) => eprintln!("cannot load {kind} certificate: {e:#}"),
            }
        }
    }

    let listener = bind(&config.socket()).await?;
    tokio::select! {
        result = tokio::spawn(sign::serve(listener, keys.clone(), config.clone())) => result?,
        result = renew(&config, &keys), if !config.is_local() => result,
    }
}

async fn bind(path: &Path) -> Result<UnixListener> {
    let listener = match UnixListener::bind(path) {
        Err(e)
            if e.kind() == ErrorKind::AddrInUse
                && fs::symlink_metadata(path)?.file_type().is_socket()
                && UnixStream::connect(path)
                    .await
                    .is_err_and(|err| err.kind() == ErrorKind::ConnectionRefused) =>
        {
            fs::remove_file(path)?;
            UnixListener::bind(path)?
        }
        result => result?,
    };
    fs::set_permissions(path, Permissions::from_mode(0o660))?;
    Ok(listener)
}

fn localhost(config: &Config, keys: &Keys) -> Result<()> {
    let identity = match Kind::Ec.load(config)? {
        Some(id) => id,
        None => {
            let key = Kind::Ec.generate()?;
            let params = rcgen::CertificateParams::new(config.names())?;
            let chain = params.self_signed(&key)?.pem();
            Kind::Ec.store(config, &key, &chain)?
        }
    };
    let cert = pem::Pem::new("CERTIFICATE", identity.key.end_entity_cert()?.as_ref());
    write_private(
        &config.state.join("localhost.pem"),
        pem::encode(&cert).as_bytes(),
    )?;
    keys.install(Kind::Ec, identity);
    Ok(())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

async fn renew(config: &Config, keys: &Keys) -> Result<()> {
    let mut attempts = [
        (Kind::Ec, Instant::now(), 0u32),
        (Kind::Rsa, Instant::now(), 0u32),
    ];
    loop {
        let mut account = None;
        for (kind, next, failures) in &mut attempts {
            if *next > Instant::now() || !keys.due(*kind) {
                continue;
            }
            match issue(config, keys, *kind, &mut account).await {
                Ok(identity) => {
                    keys.install(*kind, identity);
                    *failures = 0;
                    eprintln!("installed {kind} certificate");
                }
                Err(e) => {
                    let delay = Duration::from_secs((300 << *failures).min(3600));
                    *next = Instant::now() + delay;
                    *failures = (*failures + 1).min(4);
                    eprintln!("cannot renew {kind} certificate: {e:#}. Retrying in {delay:?}");
                }
            }
        }
        sleep(Duration::from_secs(60)).await;
    }
}

async fn issue(
    config: &Config,
    keys: &Keys,
    kind: Kind,
    account: &mut Option<Account>,
) -> Result<state::Identity> {
    let key = tokio::task::spawn_blocking(move || kind.generate()).await??;
    let chain = timeout(Duration::from_secs(300), async {
        let client = match account {
            Some(client) => client,
            None => account.insert(acme::connect(config).await?),
        };
        acme::order(client, config.names(), keys, &key).await
    })
    .await??;
    kind.store(config, &key, &chain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn restart_only_replaces_a_stale_socket() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sign.sock");
        let listener = bind(&path).await?;
        assert!(bind(&path).await.is_err());
        drop(listener);
        drop(bind(&path).await?);
        fs::remove_file(&path)?;
        fs::write(&path, b"unrelated")?;
        assert!(bind(&path).await.is_err());
        assert_eq!(fs::read(&path)?, b"unrelated");
        Ok(())
    }
}
