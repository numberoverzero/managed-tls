#!/usr/bin/env sh
set -eu

export PEBBLE_DIR="$PWD/target/pebble"
mkdir -p "$PEBBLE_DIR"
exec 9>"$PEBBLE_DIR/lock"
flock -n 9
version=github.com/letsencrypt/pebble/v2@v2.10.3
go mod download "$version"
src=$(go env GOMODCACHE)/$version
go -C "$src" build -o "$PEBBLE_DIR/" ./cmd/pebble ./cmd/pebble-challtestsrv
install -m 0644 "$src/test/certs/pebble.minica.pem" "$PEBBLE_DIR/ca.pem"
(
	cd "$src"
	sed 's/0\.0\.0\.0:/127.0.0.1:/g' test/config/pebble-config.json >"$PEBBLE_DIR/config.json"
	exec env PEBBLE_VA_NOSLEEP=1 PEBBLE_AUTHZREUSE=0 PEBBLE_WFE_NONCEREJECT=0 \
		"$PEBBLE_DIR/pebble" -config "$PEBBLE_DIR/config.json" -dnsserver 127.0.0.1:18053
) >"$PEBBLE_DIR/ca.log" 2>&1 &
ca=$!
"$PEBBLE_DIR/pebble-challtestsrv" -dnsserver 127.0.0.1:18053 -defaultIPv6= \
	-management 127.0.0.1:18055 -http01= -https01= -tlsalpn01= -doh= >"$PEBBLE_DIR/dns.log" 2>&1 &
dns=$!
trap 'kill "$ca" "$dns" 2>/dev/null || true; wait || true' EXIT
curl -qfsS --retry 10 --retry-delay 1 --retry-connrefused --noproxy '*' \
	--cacert "$PEBBLE_DIR/ca.pem" https://127.0.0.1:15000/roots/0 >"$PEBBLE_DIR/root.pem"
kill -0 "$ca" "$dns"
cargo test -p managed-tls-manager -- --ignored pebble::
