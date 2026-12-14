# managed-tls

Serve HTTPS from a Rust app. A [separate process](docs/architecture.md)
renews certificates and signs handshakes. Build the app and manager from
the same revision of `managed-tls`.

## Serve

```sh
cargo add managed-tls --git https://github.com/numberoverzero/managed-tls
```

Pass a Tower service such as an Axum router to `serve` on multithreaded Tokio.
The shutdown future tells the server when to drain open connections.

```rust
let server = managed_tls::Server::production("/etc/managed-tls.toml")?;
server.serve(app, shutdown).await?;
```

## Manager

Add these dependencies to a separate binary crate in your workspace.
The examples call its executable `managed-tls-manager`.

```sh
cargo add managed-tls-manager --git https://github.com/numberoverzero/managed-tls
cargo add anyhow
```

```rust
fn main() -> anyhow::Result<()> {
    managed_tls_manager::run()
}
```

## Localhost

Run `cargo build --workspace`, then `target/debug/managed-tls-manager localhost`
from your app directory.
Choose a port with `managed_tls::Server::localhost(8443).await?`.
Trust `target/managed-tls/localhost.pem` for `https://localhost:8443`.

## Install on Linux

1. Point each domain at the host. Include `www` for redirects.
2. Copy [config.example.toml](config.example.toml) to `/etc/managed-tls.toml`.
   Edit it and give both services read access.
3. Build with `cargo build --release --locked --workspace`.
4. Run `sudo target/release/managed-tls-manager install myapp` on the host.
   Use an existing unprivileged systemd service named `myapp.service`.
   The installer restarts both services.

## Develop

Install [Rust](https://rustup.rs), `make` and a C compiler. Run `make check`.
It formats the workspace and installs the pre-commit hook unless you already
set `core.hooksPath`.
Run `scripts/test-acme.sh` with Go and HTTP/2 curl to test issuance locally.
