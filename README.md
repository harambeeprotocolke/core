# Harambee Protocol — Core

The Go protocol library for Harambee: SCP consensus, state, datalayer, wallet,
network, access API, VM and WASM modules.

This repository holds the core library only. The node binary, installer and
Docker setup live in
[cli](https://github.com/harambeeprotocolke/cli).

## Requirements

- Go 1.25+
- To rebuild the embedded WASM modules (optional): Rust/cargo, TinyGo and
  AssemblyScript — see [`wasm/build.sh`](wasm/build.sh)

## Build and test

```bash
go build ./...
go vet ./...
go test ./...
```

The core packages ship without unit tests. Integration and stress tests live in
[`stress/`](stress/), a separate Go module:

```bash
cd stress
go build .
```

## Layout

| Path | Contents |
|------|----------|
| `access/` | HTTP API and lite client |
| `config/` | Node configuration and home directory |
| `consensus/` | Consensus helpers |
| `crypto/` | Hashing and keys |
| `datalayer/` | Ledger, backend, checkpoint, storage |
| `econ/` | Fee and economic rules |
| `gpu/` | Optional GPU acceleration |
| `mempool/` | Transaction mempool |
| `netcfg/` | Network configuration |
| `network/` | Gossip, mesh, TLS, ACME DNS |
| `node/` | Node lifecycle, genesis, registry, gateway |
| `ring/` | Node ring |
| `scp/` | State computation pipeline |
| `ssr/` | Server-side rendering support |
| `state/` | State tree |
| `sysres/` | Host resource detection and budgets |
| `types/` | Shared types |
| `vm/` | Process VM |
| `wallet/` | Wallet helpers |
| `wasmvm/` | Embedded WASM modules and runtime |
| `wasm/` | Sources for the embedded WASM modules |
| `docs/` | Invariants and genesis sync design notes |
| `stress/` | Stress and integration harness (separate module) |

## License

MIT — see [LICENSE](LICENSE).
