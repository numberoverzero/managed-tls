#!/usr/bin/env sh
set -eu

if ! command -v rustup >/dev/null 2>&1; then
	echo "Install Rust from https://rustup.rs" >&2
	exit 1
fi

rustup component list --installed >/dev/null 2>&1 || rustup toolchain install
command -v cc >/dev/null 2>&1 || { echo "Install a C compiler for AWS-LC." >&2; exit 1; }
if [ -e .git ] && ! git config --get core.hooksPath >/dev/null; then
	git config --local core.hooksPath .githooks
fi
