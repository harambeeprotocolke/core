# Harambee Protocol — Core

The Go protocol library for Harambee: SCP consensus, state, datalayer, wallet,
network, access API, VM and WASM modules.

This repository holds the core library and the `hb` node binary, installer
and Docker setup in [`cli/`](cli/).

## Run a node

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/harambeeprotocolke/core/main/cli/install.sh | sh
```

Install only, without starting a node:

```sh
curl -fsSL https://raw.githubusercontent.com/harambeeprotocolke/core/main/cli/install.sh | sh -s -- --no-start
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/harambeeprotocolke/core/main/cli/install.ps1 | iex
```

The installer puts `hb` in `~/.harambee/bin` on Linux and macOS. It starts a
local node on `https://127.0.0.1:8080`.

Docker from this repository:

```sh
git clone https://github.com/harambeeprotocolke/core.git
cd core/cli/deploy
docker compose up -d --build
```

Check a local node:

```sh
curl -k https://127.0.0.1:8080/api/v1/status
```

For a public node with your own DNS name, see
[cli/docs/run-a-node.md](cli/docs/run-a-node.md).

## Build and test

Requires Go 1.25+.

```sh
go build ./...
go vet ./...
go test ./...
```

To rebuild the embedded WASM modules (optional), you need Rust/cargo, TinyGo
and AssemblyScript. See [`wasm/build.sh`](wasm/build.sh).

## Current protocol model

- **Writes:** every write goes to the process's primary mother mempool. The
  primary assigns the slot.
- **Execution:** the primary can execute sequential writes locally or delegate
  batch shards to other mothers. All mothers can serve reads.
- **Verification dial:** `Process.Children` is the immutable spawn-time floor.
  `Message.Children` is the signed per-message dial. It can be higher than the
  floor, never lower, and the fee uses `ChildrenMultiplier`.
- **Mothers and durability:** the mother set and `MotherTarget` stay
  process-level. Mother selection is not per transaction.
- **False voids:** if a mother emits a void for a slot that the acting mother
  can still execute from its retained message, the actor executes it and slashes
  the void emitter by `10x` the transaction fee. Legitimate voids are not
  slashed.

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

## License

MIT — see [LICENSE](LICENSE).
