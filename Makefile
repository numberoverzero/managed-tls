.DEFAULT_GOAL := check
.PHONY: check

check:
	@sh scripts/init.sh
	cargo fmt --all
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace
	cargo build --workspace
	cargo build --workspace --release
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
