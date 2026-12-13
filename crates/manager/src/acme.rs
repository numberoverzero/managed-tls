use std::fs;
use std::io::ErrorKind;

use anyhow::{Context, Result, bail, ensure};
use instant_acme::{
    Account, AccountBuilder, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, KeyPair};

use super::{Config, Keys, Kind, write_private};

pub async fn issue(config: &Config, keys: &Keys, key: &KeyPair) -> Result<String> {
    let account = account(config, Account::builder()?, LetsEncrypt::Production.url()).await?;
    order(&account, config.names(), keys, key).await
}

#[cfg(test)]
pub(super) async fn issue_pebble(
    config: &Config,
    keys: &Keys,
    key: &KeyPair,
    directory: &str,
    root: &std::path::Path,
) -> Result<String> {
    let account = account(config, Account::builder_with_root(root)?, directory).await?;
    order(&account, config.names(), keys, key).await
}

async fn account(config: &Config, builder: AccountBuilder, directory: &str) -> Result<Account> {
    let path = config.state.join("account.json");
    match fs::read(&path) {
        Ok(data) => {
            let saved: serde_json::Value =
                serde_json::from_slice(&data).context("invalid ACME account")?;
            // The client follows the directory URL embedded in saved credentials.
            ensure!(
                saved["directory"] == directory,
                "wrong ACME account directory"
            );
            return builder
                .from_credentials(serde_json::from_value(saved)?)
                .await
                .context("restore ACME account");
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("read ACME account"),
    }

    let (account, credentials) = builder
        .create(
            &NewAccount {
                contact: &[&format!("mailto:{}", config.email)],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory.to_owned(),
            None,
        )
        .await
        .context("register ACME account")?;
    write_private(&path, &serde_json::to_vec(&credentials)?).context("save ACME account")?;
    Ok(account)
}

async fn order(
    account: &Account,
    names: Vec<String>,
    keys: &Keys,
    key: &KeyPair,
) -> Result<String> {
    let identifiers: Vec<_> = names.iter().cloned().map(Identifier::Dns).collect();
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
    let mut challenges = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut auth = result?;
        let name = auth.identifier().to_string();
        ensure!(names.contains(&name), "unexpected ACME identifier {name}");
        match auth.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            status => bail!("ACME authorization for {name} is {status:?}"),
        }

        let mut challenge = auth
            .challenge(ChallengeType::TlsAlpn01)
            .with_context(|| format!("no TLS-ALPN-01 challenge for {name}"))?;
        let mut params = CertificateParams::new(vec![name.clone()])?;
        params.distinguished_name = DistinguishedName::new();
        let digest = challenge.key_authorization().digest();
        params
            .custom_extensions
            .push(CustomExtension::new_acme_identifier(digest.as_ref()));
        let proof = Kind::Ec.generate()?;
        let cert = params.self_signed(&proof)?;
        challenges.push(keys.challenge(&name, proof, cert)?);
        challenge.set_ready().await?;
    }
    let retry = RetryPolicy::default();
    let status = order.poll_ready(&retry).await?;
    drop(challenges);
    ensure!(status == OrderStatus::Ready, "ACME order is {status:?}");

    let mut params = CertificateParams::new(names)?;
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(key)?;
    order.finalize_csr(csr.der()).await?;
    Ok(order.poll_certificate(&retry).await?)
}
