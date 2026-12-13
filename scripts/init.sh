#!/usr/bin/env sh
set -eu

if ! command -v rustup >/dev/null 2>&1; then
	echo "Rust is not installed. See https://rustup.rs" >&2
	exit 1
fi

rustup component list --installed >/dev/null 2>&1 || rustup toolchain install
command -v cc >/dev/null 2>&1 || { echo "Install a C compiler for AWS-LC." >&2; exit 1; }
git config --local core.hooksPath .githooks
