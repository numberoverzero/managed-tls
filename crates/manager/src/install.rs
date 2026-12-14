use std::fs::{self, File, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};
use managed_tls_core::Config;
use tempfile::NamedTempFile;

const SERVICE: &str = include_str!("../../../systemd/managed-tls.service");
const SOCKET: &str = include_str!("../../../systemd/managed-tls@.socket");
const DROP_IN: &str = include_str!("../../../systemd/app.conf");

fn check_name(app: &str) -> Result<()> {
    ensure!(
        !app.is_empty()
            && !app.starts_with('-')
            && app != "managed-tls"
            && app
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
        "pass the app service name without .service"
    );
    Ok(())
}

pub fn install(app: &str) -> Result<()> {
    check_name(app)?;
    let service = format!("{app}.service");
    let socket = format!("managed-tls@{app}.socket");
    let user = run("systemctl", &["show", "-p", "User", "--value", &service])?;
    check_user(user.trim())?;
    Config::load(Path::new("/etc/managed-tls.toml"))?;

    run("systemd-sysusers", &["--inline", "u managed-tls -"])?;
    install_files(Path::new("/"), app, File::open("/proc/self/exe")?)?;
    run("systemctl", &["daemon-reload"])?;
    run("systemctl", &["enable", &socket])?;
    run(
        "systemctl",
        &["restart", &socket, "managed-tls.service", &service],
    )?;
    Ok(())
}

fn check_user(user: &str) -> Result<()> {
    ensure!(
        !matches!(user, "" | "root" | "0" | "managed-tls"),
        "set a separate unprivileged User in the app service"
    );
    Ok(())
}

fn run(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("running {program}"))?;
    ensure!(output.status.success(), "{program} {} failed", args[0]);
    Ok(String::from_utf8(output.stdout)?)
}

fn install_files(root: &Path, app: &str, exe: impl Read) -> Result<()> {
    let units = root.join("etc/systemd/system");
    let drop_in = units.join(format!("{app}.service.d"));
    let bin = root.join("usr/local/bin");
    fs::create_dir_all(&bin)?;
    fs::create_dir_all(&drop_in)?;
    replace(&bin.join("managed-tls-manager"), exe, 0o755)?;
    replace(
        &units.join("managed-tls.service"),
        SERVICE.as_bytes(),
        0o644,
    )?;
    replace(&units.join("managed-tls@.socket"), SOCKET.as_bytes(), 0o644)?;
    replace(&drop_in.join("managed-tls.conf"), DROP_IN.as_bytes(), 0o644)
}

// Rename over the running manager so existing processes keep their executable.
fn replace(path: &Path, mut source: impl Read, mode: u32) -> Result<()> {
    let mut tmp = NamedTempFile::new_in(path.parent().unwrap())?;
    io::copy(&mut source, &mut tmp)?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(mode))?;
    tmp.persist(path)
        .with_context(|| format!("installing {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_service_names() {
        for name in ["", "-h", "app.service", "../app", "a b", "managed-tls"] {
            assert!(check_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn requires_a_separate_app_user() {
        for user in ["", "0", "root", "managed-tls"] {
            assert!(check_user(user).is_err(), "{user}");
        }
        assert!(check_user("svc").is_ok());
    }

    #[test]
    fn installs_the_manager_and_app_drop_in() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let bin = dir.path().join("usr/local/bin/managed-tls-manager");
        install_files(dir.path(), "example", &b"old"[..])?;
        let mut old = File::open(&bin)?;
        install_files(dir.path(), "example", &b"new"[..])?;
        assert_eq!(io::read_to_string(&mut old)?, "old");
        assert_eq!(fs::read_to_string(&bin)?, "new");
        assert_eq!(bin.metadata()?.permissions().mode() & 0o777, 0o755);
        let units = dir.path().join("etc/systemd/system");
        assert!(units.join("managed-tls.service").is_file());
        assert!(units.join("managed-tls@.socket").is_file());
        assert!(units.join("example.service.d/managed-tls.conf").is_file());
        Ok(())
    }
}
