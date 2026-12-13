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

## Localhost

Run `cargo install --locked --path crates/manager` from this repo.
Run `managed-tls-manager localhost` from your app directory.
Choose a port with `managed_tls::Server::localhost(8443).await?`.
Trust `target/managed-tls/localhost.pem` for `https://localhost:8443`.

## Install on Linux

1. Point each domain at the host. Include `www` for redirects.
2. Copy [config.example.toml](config.example.toml) to `/etc/managed-tls.toml`.
   Edit it and give both services read access.
3. Run `cargo build --release --locked -p managed-tls-manager`.
4. Run `sudo scripts/install.sh myapp` for an existing unprivileged systemd
   service named `myapp.service`. The installer restarts both services.

## Develop

Install [Rust](https://rustup.rs), `make` and a C compiler. Run `make check`.
It formats the workspace and installs the pre-commit hook unless you already
set `core.hooksPath`.
Run `scripts/test-acme.sh` with Go and HTTP/2 curl to test issuance locally.
