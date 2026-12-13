use std::fs::{self, DirBuilder, File};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use rcgen::{Certificate, KeyPair, PKCS_ECDSA_P384_SHA384, PKCS_RSA_SHA256, RsaKeySize};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::sign::CertifiedKey;
use tempfile::NamedTempFile;
use x509_parser::{extensions::GeneralName, parse_x509_certificate, public_key::PublicKey};

use super::Config;

pub fn open(config: &Config) -> Result<File> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&config.state)?;
    let dir = File::open(&config.state)?;
    ensure!(
        dir.metadata()?.mode() & 0o077 == 0,
        "set permissions on {} to 0700",
        config.state.display()
    );
    dir.try_lock().context("cannot lock state directory")?;
    Ok(dir)
}

pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("missing state directory")?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Kind {
    Ec,
    Rsa,
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ec => "ECDSA P-384",
            Self::Rsa => "RSA-3072",
        })
    }
}

#[derive(Clone)]
pub struct Identity {
    pub key: Arc<CertifiedKey>,
    pub renew_at: i64,
    pub expires: i64,
}

impl Kind {
    pub fn generate(self) -> Result<KeyPair> {
        Ok(match self {
            Self::Ec => KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?,
            Self::Rsa => KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_3072)?,
        })
    }

    fn path(self, config: &Config) -> PathBuf {
        config.state.join(match self {
            Self::Ec => "ec.pem",
            Self::Rsa => "rsa.pem",
        })
    }

    pub fn load(self, config: &Config) -> Result<Option<Identity>> {
        match fs::read(self.path(config)) {
            Ok(pem) => self.parse(config, &pem),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn store(self, config: &Config, key: &KeyPair, chain: &str) -> Result<Identity> {
        // One rename commits both the private key and its certificate chain.
        let pem = format!("{}{chain}", key.serialize_pem());
        let identity = self
            .parse(config, pem.as_bytes())?
            .context("certificate not valid for the configured names or time")?;
        write_private(&self.path(config), pem.as_bytes())?;
        Ok(identity)
    }

    fn parse(self, config: &Config, pem: &[u8]) -> Result<Option<Identity>> {
        let chain = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
        managed_tls_core::wire::validate_chain(&chain).context("invalid certificate chain size")?;
        let private = PrivateKeyDer::from_pem_slice(pem)?;
        let key = CertifiedKey::from_der(chain, private, &aws_lc_rs::default_provider())?;
        let certificates = key
            .cert
            .iter()
            .map(|der| {
                let (rest, cert) = parse_x509_certificate(der)?;
                ensure!(rest.is_empty(), "trailing data in certificate");
                Ok(cert)
            })
            .collect::<Result<Vec<_>>>()?;
        let leaf = certificates.first().context("missing certificate")?;
        let public = leaf.public_key().parsed()?;
        let matches = match (&public, self) {
            (PublicKey::EC(_), Self::Ec) => public.key_size() == 384,
            (PublicKey::RSA(_), Self::Rsa) => public.key_size() == 3072,
            _ => false,
        };
        ensure!(matches, "expected {self} certificate");

        let names = config.names();
        let san = leaf
            .subject_alternative_name()?
            .context("missing certificate names")?;
        let actual = &san.value.general_names;
        let covers = |name: &String| {
            actual.iter().any(|entry| {
                matches!(entry, GeneralName::DNSName(dns) if dns.eq_ignore_ascii_case(name))
            })
        };
        if certificates.iter().any(|cert| !cert.validity().is_valid())
            || actual.len() != names.len()
            || !names.iter().all(covers)
        {
            return Ok(None);
        }

        let start = leaf.validity().not_before.timestamp();
        let expires = certificates
            .iter()
            .map(|cert| cert.validity().not_after.timestamp())
            .min()
            .unwrap();
        Ok(Some(Identity {
            key: Arc::new(key),
            renew_at: start + (expires - start) * 2 / 3,
            expires,
        }))
    }
}

pub fn certified(key: &KeyPair, cert: Certificate) -> Result<Arc<CertifiedKey>> {
    // WebPKI rejects the challenge's critical acmeIdentifier extension.
    let private = PrivateKeyDer::Pkcs8(key.serialized_der().into());
    let signer = aws_lc_rs::sign::any_supported_type(&private)?;
    Ok(Arc::new(CertifiedKey::new(vec![cert.into()], signer)))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use rcgen::{CertificateParams, PKCS_ECDSA_P256_SHA256, date_time_ymd};

    use super::*;

    #[test]
    fn state_is_private_and_exclusive() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut config = Config::localhost();
        config.state = tmp.path().join("target/managed-tls");
        let lock = open(&config)?;
        assert_eq!(lock.metadata()?.mode() & 0o777, 0o700);
        assert!(open(&config).is_err());
        drop(lock);
        drop(open(&config)?);
        fs::set_permissions(&config.state, fs::Permissions::from_mode(0o750))?;
        assert!(open(&config).is_err());
        Ok(())
    }

    #[test]
    fn identities_survive_restart_and_name_reordering() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut config = Config::localhost();
        config.state = tmp.path().to_owned();
        config.domains = vec!["example.org".into(), "www.example.org".into()];
        let params = CertificateParams::new(config.names())?;
        for kind in [Kind::Ec, Kind::Rsa] {
            assert!(kind.load(&config)?.is_none());
            let key = kind.generate()?;
            let leaf = params.self_signed(&key)?;
            kind.store(&config, &key, &leaf.pem())?;
            assert_eq!(fs::metadata(kind.path(&config))?.mode() & 0o777, 0o600);
            config.domains.reverse();
            let loaded = kind.load(&config)?.unwrap();
            assert_eq!(loaded.key.end_entity_cert()?, leaf.der());
            assert_eq!(loaded.expires, params.not_after.unix_timestamp());
            assert_eq!(
                loaded.renew_at,
                loaded.expires - (params.not_after - params.not_before).whole_seconds() / 3
            );
        }
        config.domains.pop();
        assert!(Kind::Ec.load(&config)?.is_none());
        assert!(Kind::Rsa.load(&config)?.is_none());
        Ok(())
    }

    #[test]
    fn rejected_updates_preserve_a_working_certificate() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut config = Config::localhost();
        config.state = tmp.path().to_owned();
        let kind = Kind::Ec;
        let key = kind.generate()?;
        let mut params = CertificateParams::new(config.names())?;
        let original = params.self_signed(&key)?;
        kind.store(&config, &key, &original.pem())?;

        let invalid_chain = format!(
            "{}-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
            original.pem()
        );
        assert!(kind.store(&config, &key, &invalid_chain).is_err());
        assert!(
            kind.store(&config, &kind.generate()?, &original.pem())
                .is_err()
        );
        assert!(
            kind.store(&config, &key, &original.pem().repeat(17))
                .is_err()
        );
        let wrong_size = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let wrong_leaf = params.self_signed(&wrong_size)?.pem();
        assert!(kind.store(&config, &wrong_size, &wrong_leaf).is_err());
        params.not_after = date_time_ymd(2000, 1, 1);
        let expired = params.self_signed(&key)?.pem();
        assert!(kind.store(&config, &key, &expired).is_err());
        assert_eq!(
            kind.load(&config)?.unwrap().key.end_entity_cert()?,
            original.der()
        );

        write_private(
            &kind.path(&config),
            format!("{}{expired}", key.serialize_pem()).as_bytes(),
        )?;
        assert!(kind.load(&config)?.is_none());
        Ok(())
    }
}
