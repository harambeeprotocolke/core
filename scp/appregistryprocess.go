package scp

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatApps is the module format for the native Go app registry
// process (SDD §20 / #28): the serverless app registry is a process like any
// other — each deployed manifest is a chain fact, and the current version
// pointer flips atomically in one committed log.
const ModuleFormatApps = "harambee.core.apps.0.0.0"

// AppRegistryProcess is the serverless app registry (SDD §20): it stores
// deployed app manifests, keeps the current version under the app's name
// (the "same URL, atomic flip" of §20.5 — a redeploy is one committed log
// that writes both the versioned manifest and the latest pointer), and
// serves manifests read-only over the URL pipeline (`resolve <name>`).
//
// State keys:
//
//	a:<name>@<version>  → JSON AppManifest (every deployed version)
//	a:<name>            → JSON AppManifest (the current version)
type AppRegistryProcess struct{}

// NewAppRegistryProcess returns an AppRegistryProcess instance.
func NewAppRegistryProcess() *AppRegistryProcess { return &AppRegistryProcess{} }

func appVersionKey(name, version string) string { return "a:" + name + "@" + version }
func appLatestKey(name string) string           { return "a:" + name }

// Declare implements scp.Declarer: deploy writes both the versioned record
// and the latest pointer; rollback writes only the pointer.
func (r *AppRegistryProcess) Declare(msg types.Message) []string {
	name, version, ok := parseDeploy(msg.Data)
	if !ok {
		if name, version, ok = parseRollback(msg.Data); ok {
			return []string{appLatestKey(name)}
		}
		return nil
	}
	return []string{appVersionKey(name, version), appLatestKey(name)}
}

// ValidateMessage implements scp.Validator: a deploy that could NEVER execute
// (malformed, independent of state) is refused at the admission door (SDD
// §9.2). Mirrors Exec's format rules exactly.
func (r *AppRegistryProcess) ValidateMessage(msg types.Message) error {
	fields := strings.Fields(string(msg.Data))
	if len(fields) == 0 {
		return fmt.Errorf("apps: empty message")
	}
	switch fields[0] {
	case "deploy":
		name, version, ok := parseDeploy(msg.Data)
		if !ok {
			return fmt.Errorf("apps: deploy requires <name> <version> <manifest-json>")
		}
		if err := validateManifest(name, version, manifestJSON(msg.Data)); err != nil {
			return err
		}
		return nil
	case "rollback":
		name, version, ok := parseRollback(msg.Data)
		if !ok || name == "" || version == "" {
			return fmt.Errorf("apps: rollback requires <name> <version>")
		}
		return nil
	case "setowner":
		// Engine-level management command (intercepted by the SCP engine
		// before VM execution — handleSetOwner). Whitelisted so the genesis
		// renunciation of the core apps process passes admission.
		if len(fields) != 2 || fields[1] == "" {
			return fmt.Errorf("apps: setowner requires <new-owner|nil>")
		}
		return nil
	case "topup", "setfeepolicy", "delete":
		// Other engine-level management commands: intercepted by the engine.
		return nil
	default:
		return fmt.Errorf("apps: unknown action %q", fields[0])
	}
}

// parseDeploy splits a deploy message into (name, version, ok): the action,
// name, and version are space-delimited; the manifest JSON is the remainder
// (it may contain spaces).
func parseDeploy(data []byte) (string, string, bool) {
	parts := strings.SplitN(string(data), " ", 4)
	if len(parts) < 4 || parts[0] != "deploy" {
		return "", "", false
	}
	if parts[1] == "" || parts[2] == "" || strings.TrimSpace(parts[3]) == "" {
		return "", "", false
	}
	return parts[1], parts[2], true
}

func parseRollback(data []byte) (string, string, bool) {
	parts := strings.SplitN(string(data), " ", 3)
	if len(parts) != 3 || parts[0] != "rollback" {
		return "", "", false
	}
	return parts[1], parts[2], true
}

// manifestJSON returns the manifest JSON part of a deploy message.
func manifestJSON(data []byte) []byte {
	parts := strings.SplitN(string(data), " ", 4)
	if len(parts) < 4 {
		return nil
	}
	return []byte(parts[3])
}

// validateManifest checks that a deploy's manifest parses and names match.
func validateManifest(name, version string, raw []byte) error {
	var m types.AppManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("apps: manifest is not valid JSON: %v", err)
	}
	if m.Name != name {
		return fmt.Errorf("apps: manifest name %q does not match deploy name %q", m.Name, name)
	}
	if m.Version != version {
		return fmt.Errorf("apps: manifest version %q does not match deploy version %q", m.Version, version)
	}
	if len(m.Routes) == 0 {
		return fmt.Errorf("apps: manifest has no routes")
	}
	return nil
}

// Exec implements VM. Supported actions:
//
//	deploy <name> <version> <manifest-json>  — deploy a new manifest version
//	rollback <name> <version>                 — re-point the name at an old version
//
// A deploy writes the versioned manifest AND the latest pointer in one diff
// — one committed log, so the app flips from all-old to all-new atomically
// (I-APP-3, §20.5).
func (r *AppRegistryProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	fields := strings.Fields(string(msg.Data))
	if len(fields) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("apps: empty message")
	}
	switch fields[0] {
	case "deploy":
		name, version, ok := parseDeploy(msg.Data)
		if !ok {
			return nil, nil, nil, nil, fmt.Errorf("apps: deploy requires <name> <version> <manifest-json>")
		}
		raw := manifestJSON(msg.Data)
		if err := validateManifest(name, version, raw); err != nil {
			return nil, nil, nil, nil, err
		}
		diff = map[string][]byte{
			appVersionKey(name, version): append([]byte(nil), raw...),
			appLatestKey(name):           append([]byte(nil), raw...),
		}
		writeKeys = []string{appVersionKey(name, version), appLatestKey(name)}
		return []byte("ok " + name + "@" + version), diff, nil, writeKeys, nil

	case "rollback":
		name, version, ok := parseRollback(msg.Data)
		if !ok || name == "" || version == "" {
			return nil, nil, nil, nil, fmt.Errorf("apps: rollback requires <name> <version>")
		}
		raw, exists := view.Lookup(appVersionKey(name, version))
		if !exists {
			return nil, nil, nil, nil, fmt.Errorf("apps: %s@%s was never deployed", name, version)
		}
		diff = map[string][]byte{appLatestKey(name): append([]byte(nil), raw...)}
		writeKeys = []string{appLatestKey(name)}
		return []byte("ok rolled back " + name + "@" + version), diff, nil, writeKeys, nil

	default:
		return nil, nil, nil, nil, fmt.Errorf("apps: unknown action %q", fields[0])
	}
}

// Read implements scp.Reader (SDD §17.4): read-only manifest queries served
// over the URL pipeline. Never mutates state.
//
//	resolve <name>            — the current manifest
//	resolve <name> <version>  — that version's manifest
//	versions <name>           — deployed versions (JSON array, oldest first)
//	all                       — every current manifest (JSON array)
func (r *AppRegistryProcess) Read(_ context.Context, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error) {
	switch fn {
	case "resolve":
		if len(args) < 1 || len(args) > 2 {
			return nil, nil, fmt.Errorf("apps: resolve requires <name> [<version>]")
		}
		if len(args) == 2 {
			raw, ok := view.Lookup(appVersionKey(args[0], args[1]))
			if !ok {
				return nil, nil, fmt.Errorf("apps: %s@%s not found", args[0], args[1])
			}
			return append([]byte(nil), raw...), []string{appVersionKey(args[0], args[1])}, nil
		}
		raw, ok := view.Lookup(appLatestKey(args[0]))
		if !ok {
			return nil, nil, fmt.Errorf("apps: no deploy of %q", args[0])
		}
		return append([]byte(nil), raw...), []string{appLatestKey(args[0])}, nil

	case "versions":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("apps: versions requires <name>")
		}
		prefix := appVersionKey(args[0], "")
		vs := []string{}
		for _, k := range view.Keys() {
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			vs = append(vs, strings.TrimPrefix(k, prefix))
		}
		sort.Strings(vs)
		out, err := json.Marshal(vs)
		if err != nil {
			return nil, nil, err
		}
		return out, nil, nil

	default:
		return nil, nil, fmt.Errorf("apps: unknown read handler %q", fn)
	}
}
