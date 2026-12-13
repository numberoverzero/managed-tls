#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

pub mod wire;

pub async fn accept<T, F: Future<Output = std::io::Result<T>>>(next: impl Fn() -> F) -> T {
    use std::io::ErrorKind::*;
    loop {
        match next().await {
            Ok(connection) => return connection,
            Err(e) if matches!(e.kind(), Interrupted | ConnectionAborted | ConnectionReset) => {}
            Err(e) => {
                eprintln!("accept failed: {e}");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub domains: Vec<String>,
    pub email: String,
    pub state: PathBuf,
    #[serde(default)]
    pub redirect_www: bool,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let data = fs::read_to_string(path).with_context(|| path.display().to_string())?;
        Self::parse(&data)
    }

    fn parse(data: &str) -> Result<Self> {
        let mut config: Self = toml::from_str(data)?;
        ensure!(config.state.is_absolute(), "state must be an absolute path");
        ensure!(
            config
                .email
                .split_once('@')
                .is_some_and(|(user, domain)| !user.is_empty()
                    && !user.contains(char::is_whitespace)
                    && valid_domain(domain)),
            "invalid contact email"
        );
        for domain in &mut config.domains {
            domain.make_ascii_lowercase();
            ensure!(
                !config.redirect_www || !domain.starts_with("www."),
                "remove www. from {domain} when redirect_www is on"
            );
        }
        let names = config.names();
        ensure!(
            (1..=100).contains(&names.len()),
            "configure 1 to 100 names including www aliases"
        );
        let mut seen = HashSet::new();
        for name in &names {
            ensure!(valid_domain(name), "invalid domain {name}");
            ensure!(seen.insert(name), "duplicate domain {name}");
        }
        Ok(config)
    }

    pub fn localhost() -> Self {
        Self {
            domains: vec!["localhost".into()],
            email: String::new(),
            state: "target/managed-tls".into(),
            redirect_www: false,
        }
    }

    pub fn is_local(&self) -> bool {
        self.domains == ["localhost"]
    }

    pub fn socket(&self) -> PathBuf {
        if self.is_local() {
            self.state.join("sign.sock")
        } else {
            "/run/managed-tls/sign.sock".into()
        }
    }

    pub fn names(&self) -> Vec<String> {
        let mut names = self.domains.clone();
        if self.redirect_www {
            names.extend(self.domains.iter().map(|name| format!("www.{name}")));
        }
        names
    }

    pub fn canonical(&self, host: &str) -> Option<&str> {
        let mut name = host;
        if self.redirect_www
            && host
                .get(..4)
                .is_some_and(|s| s.eq_ignore_ascii_case("www."))
        {
            name = &host[4..];
        }
        self.domains
            .iter()
            .find(|d| d.eq_ignore_ascii_case(name))
            .map(String::as_str)
    }
}

fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.contains('.')
        && domain
            .rsplit('.')
            .next()
            .unwrap()
            .bytes()
            .any(|b| b.is_ascii_alphabetic())
        && domain.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = r#"
        domains = ["Example.org", "docs.example.org"]
        email = "admin@example.org"
        state = "/var/lib/managed-tls"
    "#;

    #[test]
    fn aliases_are_explicit() {
        let site = Config::parse(SITE).unwrap();
        assert_eq!(site.names(), ["example.org", "docs.example.org"]);
        assert_eq!(site.canonical("www.example.org"), None);
        let site = Config::parse(&format!("{SITE}\nredirect_www = true")).unwrap();
        assert_eq!(site.canonical("WWW.Example.org"), Some("example.org"));
        assert_eq!(
            site.canonical("www.docs.example.org"),
            Some("docs.example.org")
        );
        assert_eq!(site.canonical("www.example.org.attacker.test"), None);
        assert_eq!(site.names().len(), 4);
    }

    #[test]
    fn invalid_configuration_fails_before_issuance() {
        for name in [
            "*.example.org",
            "DOCS.example.org",
            "127.0.0.1",
            "localhost",
            "-example.org",
            "bad..org",
            "example.org:443",
            "example.org/path",
        ] {
            assert!(
                Config::parse(&SITE.replace("Example.org", name)).is_err(),
                "{name}"
            );
        }
        assert!(Config::parse(&SITE.replace("/var", "var")).is_err());
        assert!(Config::parse(&format!("{SITE}\nredirect = true")).is_err());
    }
}
