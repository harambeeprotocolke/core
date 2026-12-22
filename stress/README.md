# hb-stress

The Harambee stress test harness. Multi-node mesh testing with fault injection, load generation, and convergence assertion.

## Build from source

```bash
cd stress
go build -o hb-stress .
```

The binary starts nodes with `hb-cli node`; pass `-bin /path/to/hb-cli` or keep
`hb-cli` on your `PATH`.

## Usage

```bash
# Run a 4-node stress test
./hb-stress stress -nodes 4 -procs 3 -rate 20 -secs 60

# Run with churn (fault injection)
./hb-stress stress -nodes 6 -procs 3 -churn -churn-every 30s

# Start a stress daemon (used by the harness)
./hb-stress stress-node --id n0 --addr 127.0.0.1:18090
```

## Dependencies

- `github.com/harambeeprotocolke/core` — core protocol library
  (resolved locally through `replace => ../`)
