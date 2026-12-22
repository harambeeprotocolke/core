#!/usr/bin/env bash
# Rebuild every wasm artifact checked into core/wasmvm and copy it over.
#
#   wasm/build.sh            # all three languages + vault
#   TINYGO=/path/tinygo ...  # override the TinyGo binary (default ~/tinygo)
#
# Toolchains: cargo (rustup, wasm32-unknown-unknown), npx asc (hello-as
# npm install), TinyGo (wasm-unknown target). After this, run:
#   cd .. && go test ./wasmvm/ -count=1   # cross-language conformance
set -euo pipefail
cd "$(dirname "$0")"

CORE=../wasmvm
TINYGO="${TINYGO:-$HOME/tinygo/bin/tinygo}"

echo "→ rust (cargo)"
cargo build --release --target wasm32-unknown-unknown -p harambee-vault -p harambee-hns -p harambee-gateway -p harambee-db -p harambee-hello-rust
cp target/wasm32-unknown-unknown/release/harambee_hello_rust.wasm "$CORE/testdata/hello_rust.wasm"
cp target/wasm32-unknown-unknown/release/harambee_vault.wasm "$CORE/vault_module.wasm"
cp target/wasm32-unknown-unknown/release/harambee_hns.wasm "$CORE/hns_module.wasm"
cp target/wasm32-unknown-unknown/release/harambee_gateway.wasm "$CORE/gateway_module.wasm"
cp target/wasm32-unknown-unknown/release/harambee_db.wasm "$CORE/db_module.wasm"

echo "→ assemblyscript (asc)"
(cd hello-as && npx asc assembly/index.ts --outFile build/hello_as.wasm --optimize --use abort=assembly/index/hbAbort)
cp hello-as/build/hello_as.wasm "$CORE/testdata/hello_as.wasm"

echo "→ tinygo"
mkdir -p hello-go/build
(cd hello-go && "$TINYGO" build -o build/hello_go.wasm -target wasm-unknown -no-debug .)
cp hello-go/build/hello_go.wasm "$CORE/testdata/hello_go.wasm"

echo "✓ artifacts:"
ls -la "$CORE/vault_module.wasm" "$CORE/hns_module.wasm" "$CORE/gateway_module.wasm" "$CORE"/testdata/*.wasm
