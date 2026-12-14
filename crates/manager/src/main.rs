#![forbid(unsafe_code)]

fn main() -> anyhow::Result<()> {
    managed_tls_manager::run()
}
