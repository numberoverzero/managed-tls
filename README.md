# managed-tls

[Automatic HTTPS for Rust services](docs/architecture.md)

## Setup

Install [Rust](https://rustup.rs), `make` and a C compiler. Run `make check`.
For the local ACME test, run `scripts/test-acme.sh` with Go and HTTP/2 curl.

## Serve

Pass a Tower service such as an Axum router and a shutdown future on a
multithreaded Tokio runtime.

```rust
let server = managed_tls::Server::production("/etc/managed-tls.toml")?;
server.serve(app, shutdown).await?;
```

For local development, run `cargo install --locked --path crates/manager`.
From the app directory, run `managed-tls-manager localhost` and use
`managed_tls::Server::localhost().await?`. Trust
`target/managed-tls/localhost.pem` for `https://localhost:8443`.

## Install

1. Point the domains at the host, including `www` if enabled.
2. Fill in `/etc/managed-tls.toml` from [config.example.toml](config.example.toml).
   Both services need read access.
3. Run `sudo scripts/install.sh myapp` for an existing unprivileged
   `myapp.service`. This restarts the app and certificate manager.
