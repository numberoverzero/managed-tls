use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use managed_tls_core::wire::{self, Select, Selected};
use rustls::SignatureScheme;
use rustls::sign::{CertifiedKey, Signer};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use super::{Config, Kind, now, state};

#[derive(Default)]
pub struct Keys {
    sites: RwLock<BTreeMap<Kind, state::Identity>>,
    challenges: RwLock<BTreeMap<String, Arc<CertifiedKey>>>,
}

impl Keys {
    pub fn install(&self, kind: Kind, identity: state::Identity) {
        self.sites.write().unwrap().insert(kind, identity);
    }

    pub fn due(&self, kind: Kind) -> bool {
        self.sites
            .read()
            .unwrap()
            .get(&kind)
            .is_none_or(|id| now() >= id.renew_at)
    }

    pub fn challenge(
        &self,
        name: &str,
        key: rcgen::KeyPair,
        cert: rcgen::Certificate,
    ) -> Result<Challenge<'_>> {
        let key = state::certified(&key, cert)?;
        self.challenges
            .write()
            .unwrap()
            .insert(name.to_owned(), key);
        Ok(Challenge {
            keys: self,
            name: name.to_owned(),
        })
    }

    fn select(&self, hello: Select) -> Option<(Arc<CertifiedKey>, Box<dyn Signer>)> {
        let offered: Vec<_> = hello
            .schemes
            .into_iter()
            .map(SignatureScheme::from)
            .collect();
        let choose = |key: &Arc<CertifiedKey>| {
            key.key
                .choose_scheme(&offered)
                .map(|signer| (key.clone(), signer))
        };
        if hello.challenge {
            return choose(self.challenges.read().unwrap().get(&hello.name)?);
        }
        let sites = self.sites.read().unwrap();
        [Kind::Ec, Kind::Rsa]
            .iter()
            .filter_map(|kind| sites.get(kind))
            .filter(|id| id.expires > now())
            .find_map(|id| choose(&id.key))
    }
}

pub struct Challenge<'a> {
    keys: &'a Keys,
    name: String,
}

impl Drop for Challenge<'_> {
    fn drop(&mut self) {
        self.keys.challenges.write().unwrap().remove(&self.name);
    }
}

pub async fn serve(listener: UnixListener, keys: Arc<Keys>, config: Arc<Config>) -> Result<()> {
    let slots = Arc::new(Semaphore::new(256));
    loop {
        let (socket, _) = managed_tls_core::accept(|| listener.accept()).await;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let keys = keys.clone();
        let config = config.clone();
        tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(5), sign(socket, &keys, &config)).await;
            drop(slot);
        });
    }
}

async fn sign(mut socket: UnixStream, keys: &Keys, config: &Config) -> Result<()> {
    let hello: Select = wire::recv(&mut socket).await?;
    ensure!(config.canonical(&hello.name).is_some(), "unknown name");
    let (key, signer) = keys.select(hello).context("no matching key")?;
    let selected = Selected {
        chain: key.cert.iter().map(|c| c.to_vec()).collect(),
        scheme: signer.scheme().into(),
    };
    wire::send(&mut socket, &selected).await?;
    let message: Vec<u8> = wire::recv(&mut socket).await?;
    ensure!(server_handshake(&message), "expected TLS server signature");
    let signature = signer.sign(&message)?;
    wire::send(&mut socket, &signature).await?;
    Ok(())
}

// Only sign a TLS 1.3 server CertificateVerify or a TLS 1.2 ECDHE ServerKeyExchange.
fn server_handshake(message: &[u8]) -> bool {
    if let Some(hash) = message
        .strip_prefix(&[0x20; 64])
        .and_then(|m| m.strip_prefix(b"TLS 1.3, server CertificateVerify\0"))
    {
        return matches!(hash.len(), 32 | 48);
    }
    match message.get(64..) {
        Some([3, 0, 29, 32, key @ ..]) => key.len() == 32,
        Some([3, 0, 23, 65, 4, point @ ..]) => point.len() == 64,
        Some([3, 0, 24, 97, 4, point @ ..]) => point.len() == 96,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn select(challenge: bool) -> Select {
        Select {
            name: "localhost".into(),
            challenge,
            schemes: vec![SignatureScheme::ECDSA_NISTP384_SHA384.into()],
        }
    }

    #[test]
    fn proof_is_only_visible_during_validation() -> Result<()> {
        let keys = Keys::default();
        let key = Kind::Ec.generate()?;
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])?.self_signed(&key)?;
        let proof = keys.challenge("localhost", key, cert)?;
        assert!(keys.select(select(true)).is_some());
        assert!(keys.select(select(false)).is_none());
        drop(proof);
        assert!(keys.select(select(true)).is_none());
        Ok(())
    }

    #[tokio::test]
    async fn untrusted_signing_requests_get_no_signature() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let config = Config {
            state: dir.path().into(),
            ..Config::localhost()
        };
        let keys = Keys::default();
        crate::localhost(&config, &keys)?;
        let (mut client, server) = UnixStream::pair()?;
        let request = async {
            wire::send(&mut client, &select(false)).await?;
            let _: Selected = wire::recv(&mut client).await?;
            wire::send(&mut client, &b"unrelated data").await?;
            assert!(wire::recv::<Vec<u8>>(&mut client).await.is_err());
            Ok::<_, anyhow::Error>(())
        };
        let (result, response) = tokio::join!(sign(server, &keys, &config), request);
        assert!(result.is_err());
        response
    }
}
