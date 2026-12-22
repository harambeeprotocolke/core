package scp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatRegistry is the module format for the native Go registry
// process (SDD §20.7): the Harambee Package Registry is a process like any
// other — its records are chain facts, replicated and queryable by URL.
const ModuleFormatRegistry = types.ModuleFormatRegistry

// RegistryProcess is the Harambee Package Registry (SDD §20): a versioned
// catalog of content-addressed module artifacts. Publishing is a message to
// this process (`publish <name> <version> <format> <moduleID> …`), so every
// record is a signed, committed log — the registry is just another process.
// Resolution is read-only (the Reader capability), so `GET
// /registry~process@1.0/call/resolve/<name>` serves records over the URL
// pipeline (SDD §17).
//
// State keys: `m:<name>@<version>` → JSON Module record.
type RegistryProcess struct{}

// NewRegistryProcess returns a RegistryProcess instance.
func NewRegistryProcess() *RegistryProcess { return &RegistryProcess{} }

// moduleKey is the state key for a name@version record.
func moduleKey(name, version string) string {
	return "m:" + name + "@" + version
}

// Declare implements scp.Declarer: `publish` writes exactly the
// name@version record key; the read-only actions write nothing.
func (r *RegistryProcess) Declare(msg types.Message) []string {
	name, version, ok := parsePublish(msg.Data)
	if !ok {
		return nil
	}
	return []string{moduleKey(name, version)}
}

// ValidateMessage implements scp.Validator: a publish that could NEVER
// execute (malformed, independent of state) is refused at the admission
// door, so a granted slot is never burned by registry garbage (SDD §9.2).
// The checks mirror Exec's format rules exactly.
func (r *RegistryProcess) ValidateMessage(msg types.Message) error {
	fields := strings.Fields(string(msg.Data))
	if len(fields) == 0 {
		return fmt.Errorf("registry: empty message")
	}
	switch fields[0] {
	case "publish":
		_, _, ok := parsePublish(msg.Data)
		if !ok {
			return fmt.Errorf("registry: publish requires <name> <version> <format> <moduleID-hex> [source=<hex>] [gosum=<hex>] [wasmsafe=<0|1>]")
		}
		if err := validPublishFlags(fields[5:]); err != nil {
			return err
		}
		raw, err := hex.DecodeString(fields[4])
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("registry: module id must be a 32-byte hex hash")
		}
		var moduleID hash.H256
		copy(moduleID[:], raw)
		if moduleID == (hash.H256{}) {
			return fmt.Errorf("registry: module id must be a content hash (non-zero)")
		}
		return nil
	default:
		return fmt.Errorf("registry: unknown action %q", fields[0])
	}
}

// parsePublish splits a publish message into (name, version, ok): the four
// positional arguments plus optional flags. Mirrored by Declare and Exec.
func parsePublish(data []byte) (string, string, bool) {
	fields := strings.Fields(string(data))
	if len(fields) < 5 || fields[0] != "publish" {
		return "", "", false
	}
	if fields[1] == "" || fields[2] == "" || fields[3] == "" || fields[4] == "" {
		return "", "", false
	}
	return fields[1], fields[2], true
}

// validPublishFlags validates the optional source=/gosum=/wasmsafe= flags.
func validPublishFlags(flags []string) error {
	for _, f := range flags {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			return fmt.Errorf("registry: bad flag %q", f)
		}
		switch k {
		case "source", "gosum":
			if len(v) != 64 {
				return fmt.Errorf("registry: %s must be a 32-byte hex hash", k)
			}
			if _, err := hex.DecodeString(v); err != nil {
				return fmt.Errorf("registry: %s must be hex", k)
			}
		case "wasmsafe":
			if v != "0" && v != "1" {
				return fmt.Errorf("registry: wasmsafe must be 0 or 1")
			}
		default:
			return fmt.Errorf("registry: unknown flag %q", f)
		}
	}
	return nil
}

// parseFlags extracts the optional flags into a Module record.
func parseFlags(flags []string, m *types.Module) error {
	for _, f := range flags {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "source":
			raw, _ := hex.DecodeString(v)
			copy(m.SourceHash[:], raw)
		case "gosum":
			raw, _ := hex.DecodeString(v)
			copy(m.GoSumHash[:], raw)
		case "wasmsafe":
			m.WASMSafe = v == "1"
		}
	}
	return nil
}

// Exec implements VM. Supported actions:
//
//	publish <name> <version> <format> <moduleID-hex> [source=<hex>]
//	        [gosum=<hex>] [wasmsafe=<0|1>]   — register a module artifact
//
// Publishing writes the name@version record (a chain fact); resolving is
// read-only and lives in the Reader handlers.
func (r *RegistryProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	fields := strings.Fields(string(msg.Data))
	if len(fields) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("registry: empty message")
	}
	switch fields[0] {
	case "publish":
		name, version, ok := parsePublish(msg.Data)
		if !ok {
			return nil, nil, nil, nil, fmt.Errorf("registry: publish requires <name> <version> <format> <moduleID-hex> [flags]")
		}
		if err := validPublishFlags(fields[5:]); err != nil {
			return nil, nil, nil, nil, err
		}
		raw, err := hex.DecodeString(fields[4])
		if err != nil || len(raw) != 32 {
			return nil, nil, nil, nil, fmt.Errorf("registry: module id must be a 32-byte hex hash")
		}
		var moduleID hash.H256
		copy(moduleID[:], raw)
		if moduleID == (hash.H256{}) {
			return nil, nil, nil, nil, fmt.Errorf("registry: module id must be a content hash (non-zero)")
		}
		rec := types.Module{
			Name:        name,
			Version:     version,
			Format:      fields[3],
			ModuleID:    moduleID,
			Author:      msg.From,
			PublishedAt: msg.Timestamp,
		}
		if err := parseFlags(fields[5:], &rec); err != nil {
			return nil, nil, nil, nil, err
		}
		rawRec, err := json.Marshal(rec)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		key := moduleKey(name, version)
		diff = map[string][]byte{key: rawRec}
		writeKeys = []string{key}
		return []byte("ok " + name + "@" + version), diff, nil, writeKeys, nil

	default:
		return nil, nil, nil, nil, fmt.Errorf("registry: unknown action %q", fields[0])
	}
}

// Read implements scp.Reader (SDD §17.4): read-only registry queries served
// over the URL pipeline. Never mutates state.
//
//	resolve <name>            — the latest version's record
//	resolve <name> <version>  — that version's record
//	versions <name>           — the version list (JSON array, oldest first)
//	all                       — every record (JSON array)
func (r *RegistryProcess) Read(_ context.Context, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error) {
	readKeys = []string{}
	switch fn {
	case "resolve":
		if len(args) < 1 || len(args) > 2 {
			return nil, nil, fmt.Errorf("registry: resolve requires <name> [<version>]")
		}
		name := args[0]
		if len(args) == 2 {
			key := moduleKey(name, args[1])
			raw, ok := view.Lookup(key)
			if !ok {
				return nil, nil, fmt.Errorf("registry: %s@%s not found", name, args[1])
			}
			return append([]byte(nil), raw...), append(readKeys, key), nil
		}
		best, bestKey, ok := latestRecord(name, view)
		if !ok {
			return nil, nil, fmt.Errorf("registry: no versions of %q", name)
		}
		return append([]byte(nil), best...), append(readKeys, bestKey), nil

	case "versions":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("registry: versions requires <name>")
		}
		vs := versionList(args[0], view)
		out, err := json.Marshal(vs)
		if err != nil {
			return nil, nil, err
		}
		return out, readKeys, nil

	case "all":
		recs := []types.Module{}
		keys := []string{}
		view.Range(func(k string, raw []byte) bool {
			if !strings.HasPrefix(k, "m:") {
				return true
			}
			var rec types.Module
			if err := json.Unmarshal(raw, &rec); err != nil {
				return true
			}
			recs = append(recs, rec)
			keys = append(keys, k)
			return true
		})
		sort.Slice(recs, func(i, j int) bool {
			return recs[i].Name+"@"+recs[i].Version < recs[j].Name+"@"+recs[j].Version
		})
		out, err := json.Marshal(recs)
		if err != nil {
			return nil, nil, err
		}
		return out, keys, nil

	default:
		return nil, nil, fmt.Errorf("registry: unknown read handler %q", fn)
	}
}

// latestRecord returns the JSON of the newest record for a name (highest
// published-at, tie-broken by version) and its state key.
func latestRecord(name string, view *state.Working) ([]byte, string, bool) {
	prefix := "m:" + name + "@"
	var best []byte
	bestKey := ""
	bestAt := int64(-1)
	bestVer := ""
	view.Range(func(k string, raw []byte) bool {
		if !strings.HasPrefix(k, prefix) {
			return true
		}
		ver := strings.TrimPrefix(k, prefix)
		var rec types.Module
		if err := json.Unmarshal(raw, &rec); err != nil {
			return true
		}
		if rec.PublishedAt > bestAt || (rec.PublishedAt == bestAt && ver > bestVer) {
			best, bestKey, bestAt, bestVer = raw, k, rec.PublishedAt, ver
		}
		return true
	})
	return best, bestKey, best != nil
}

// versionList returns the versions of a name in publication order.
func versionList(name string, view *state.Working) []string {
	prefix := "m:" + name + "@"
	type v struct {
		ver string
		at  int64
	}
	vs := []v{}
	view.Range(func(k string, raw []byte) bool {
		if !strings.HasPrefix(k, prefix) {
			return true
		}
		var rec types.Module
		if err := json.Unmarshal(raw, &rec); err != nil {
			return true
		}
		vs = append(vs, v{ver: strings.TrimPrefix(k, prefix), at: rec.PublishedAt})
		return true
	})
	sort.Slice(vs, func(i, j int) bool { return vs[i].at < vs[j].at })
	out := make([]string, 0, len(vs))
	for _, x := range vs {
		out = append(out, x.ver)
	}
	return out
}
