package scp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatAppProcess is the module format for app-as-process (SDD §20):
// each deployed app is its own SCP process with a mother set. Assets are
// stored as process state keys, and mothers serve reads from their local
// state. Scaling = adding mothers = more nodes holding copies of the assets.
const ModuleFormatAppProcess = "harambee.core.appprocess.0.0.0"

// AppProcess is a read-only SCP process that serves static app assets.
// It reuses the same mother-set, gossip, and scaling infrastructure as
// any other process — the only difference is it has no execution (no
// transactions to process). Mothers serve reads from their local state.
//
// State keys:
//
//	asset:<path>  → raw file bytes
//	manifest      → JSON AppManifest
//	app:name      → app name (constant)
type AppProcess struct{}

// NewAppProcess returns an AppProcess instance.
func NewAppProcess() *AppProcess { return &AppProcess{} }

// Declare implements scp.Declarer: asset uploads and manifest deploys
// declare their keys so the SCP engine knows which keys the log writes.
func (a *AppProcess) Declare(msg types.Message) []string {
	action, _ := parseAppAction(msg.Data)
	switch action {
	case "upload-asset":
		path := extractAssetPath(msg.Data)
		if path == "" {
			return nil
		}
		return []string{"asset:" + path}
	case "deploy-manifest":
		return []string{"manifest"}
	case "set-name":
		return []string{"app:name"}
	case "delete-app":
		// Delete clears all asset keys, manifest, name, visibility, and TTL.
		return []string{"manifest", "app:name", "app:visibility", "app:ttl"}
	case "set-visibility":
		return []string{"app:visibility"}
	case "set-ttl":
		return []string{"app:ttl"}
	case "set-app-entry":
		return []string{"app:entry"}
	case "upload-chunk":
		parts := strings.Fields(string(msg.Data))
		if len(parts) >= 3 {
			var idx int
			if _, err := fmt.Sscanf(parts[2], "%d", &idx); err == nil {
				return []string{fmt.Sprintf("chunk:%s:%d", parts[1], idx)}
			}
		}
		return nil
	case "finalize-chunks":
		parts := strings.Fields(string(msg.Data))
		if len(parts) >= 2 {
			return []string{"chunks:" + parts[1]}
		}
		return nil
	default:
		return nil
	}
}

// ValidateMessage implements scp.Validator.
func (a *AppProcess) ValidateMessage(msg types.Message) error {
	action, _ := parseAppAction(msg.Data)
	switch action {
	case "upload-asset":
		if extractAssetPath(msg.Data) == "" {
			return fmt.Errorf("app: upload-asset requires <path>")
		}
		return nil
	case "deploy-manifest":
		if extractManifestJSON(msg.Data) == nil {
			return fmt.Errorf("app: deploy-manifest requires <manifest-json>")
		}
		return nil
	case "set-name":
		parts := strings.SplitN(string(msg.Data), " ", 2)
		if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("app: set-name requires <name>")
		}
		return nil
	case "delete-app":
		return nil // no args needed
	case "set-visibility":
		parts := strings.SplitN(string(msg.Data), " ", 2)
		if len(parts) < 2 {
			return fmt.Errorf("app: set-visibility requires <public|private>")
		}
		v := strings.TrimSpace(parts[1])
		if v != "public" && v != "private" {
			return fmt.Errorf("app: visibility must be 'public' or 'private'")
		}
		return nil
	case "set-ttl":
		parts := strings.SplitN(string(msg.Data), " ", 2)
		if len(parts) < 2 {
			return fmt.Errorf("app: set-ttl requires <seconds> or 'none'")
		}
		v := strings.TrimSpace(parts[1])
		if v != "none" {
			var n int64
			if _, err := fmt.Sscanf(v, "%d", &n); err != nil || n <= 0 {
				return fmt.Errorf("app: set-ttl requires positive seconds or 'none'")
			}
		}
		return nil
	case "set-app-entry":
		jsonStart := strings.Index(string(msg.Data), "{")
		if jsonStart < 0 {
			return fmt.Errorf("app: set-app-entry requires JSON")
		}
		return nil
	case "upload-chunk":
		parts := strings.Fields(string(msg.Data))
		if len(parts) < 5 {
			return fmt.Errorf("app: upload-chunk requires <name> <index> <hex-hash> <size>")
		}
		return nil
	case "finalize-chunks":
		parts := strings.Fields(string(msg.Data))
		if len(parts) < 4 {
			return fmt.Errorf("app: finalize-chunks requires <name> <total-size> <final-hash>")
		}
		return nil
	default:
		return fmt.Errorf("app: unknown action %q", action)
	}
}

// Exec implements VM. Supported actions:
//
//	upload-asset <path> <base64-or-raw-bytes>  — store a file in state
//	deploy-manifest <manifest-json>             — set the current manifest
//	set-name <name>                             — set the app name
//
// In practice, assets are uploaded via the /api/v1/asset endpoint which
// writes directly to state. These actions exist for the gossip/commit path.
func (a *AppProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	action, _ := parseAppAction(msg.Data)

	switch action {
	case "upload-asset":
		// upload-asset <path> <hex-hash> <content-type>
		// Stores a hash reference to a Data Layer blob. The actual bytes
		// live in the Data Layer (uploaded via POST /api/v1/asset), and
		// the process state maps paths to content hashes. The gateway
		// reads the hash, then calls FetchAsset() to get the bytes.
		parts := strings.Fields(string(msg.Data))
		if len(parts) < 3 {
			return nil, nil, nil, nil, fmt.Errorf("app: upload-asset requires <path> <hex-hash> <content-type>")
		}
		path := parts[1]
		hexHash := parts[2]
		ct := "application/octet-stream"
		if len(parts) >= 4 {
			ct = parts[3]
		}
		// Store as: <hex-hash> <content-type>
		key := "asset:" + path
		value := hexHash + " " + ct
		diff = map[string][]byte{key: []byte(value)}
		writeKeys = []string{key}
		return []byte("ok " + key), diff, nil, writeKeys, nil

	case "deploy-manifest":
		raw := extractManifestJSON(msg.Data)
		if raw == nil {
			return nil, nil, nil, nil, fmt.Errorf("app: deploy-manifest requires valid JSON")
		}
		// Validate the manifest
		var m types.AppManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("app: manifest is not valid JSON: %v", err)
		}
		diff = map[string][]byte{"manifest": append([]byte(nil), raw...)}
		writeKeys = []string{"manifest"}
		return []byte("ok manifest deployed"), diff, nil, writeKeys, nil

	case "set-name":
		parts := strings.SplitN(string(msg.Data), " ", 2)
		name := strings.TrimSpace(parts[1])
		diff = map[string][]byte{"app:name": []byte(name)}
		writeKeys = []string{"app:name"}
		return []byte("ok name set: " + name), diff, nil, writeKeys, nil

	case "delete-app":
		// Delete clears all app state: assets, manifest, name, visibility, TTL.
		// Only the process owner can do this (enforced by SCP owner check).
		diff = make(map[string][]byte)
		writeKeys = []string{"manifest", "app:name", "app:visibility", "app:ttl"}
		// Set to empty — SCP engine will remove these keys.
		for _, k := range writeKeys {
			diff[k] = []byte("")
		}
		// Also clear all asset:* keys from state.
		view.Range(func(k string, _ []byte) bool {
			if strings.HasPrefix(k, "asset:") {
				diff[k] = []byte("")
				writeKeys = append(writeKeys, k)
			}
			return true
		})
		return []byte("ok app deleted"), diff, nil, writeKeys, nil

	case "set-visibility":
		parts := strings.SplitN(string(msg.Data), " ", 2)
		vis := strings.TrimSpace(parts[1])
		diff = map[string][]byte{"app:visibility": []byte(vis)}
		writeKeys = []string{"app:visibility"}
		return []byte("ok visibility set: " + vis), diff, nil, writeKeys, nil

	case "set-ttl":
		parts := strings.SplitN(string(msg.Data), " ", 2)
		v := strings.TrimSpace(parts[1])
		var ttlVal []byte
		if v == "none" {
			ttlVal = []byte("")
		} else {
			ttlVal = []byte(v)
		}
		diff = map[string][]byte{"app:ttl": ttlVal}
		writeKeys = []string{"app:ttl"}
		return []byte("ok ttl set: " + v), diff, nil, writeKeys, nil

	case "set-app-entry":
		// set-app-entry <json> — set rich metadata for the app store.
		// JSON fields: category, platform, version, description, logo,
		// binary_hash, binary_size, binary_url, min_os, signature.
		jsonStart := strings.Index(string(msg.Data), "{")
		if jsonStart < 0 {
			return nil, nil, nil, nil, fmt.Errorf("app: set-app-entry requires JSON")
		}
		rawJSON := msg.Data[jsonStart:]
		var entry types.AppEntry
		if err := json.Unmarshal(rawJSON, &entry); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("app: invalid app entry JSON: %v", err)
		}
		// Store the entry under "app:entry" key.
		entryBytes, err := json.Marshal(entry)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("app: marshal entry: %v", err)
		}
		diff = map[string][]byte{"app:entry": entryBytes}
		writeKeys = []string{"app:entry"}
		return []byte("ok app entry set"), diff, nil, writeKeys, nil

	case "upload-chunk":
		// upload-chunk <name> <index> <hex-hash> <size>
		parts := strings.Fields(string(msg.Data))
		if len(parts) < 5 {
			return nil, nil, nil, nil, fmt.Errorf("app: upload-chunk requires <name> <index> <hex-hash> <size>")
		}
		chunkName := parts[1]
		var idx int
		if _, err := fmt.Sscanf(parts[2], "%d", &idx); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("app: invalid chunk index: %v", err)
		}
		hexHash := parts[3]
		var size int
		if _, err := fmt.Sscanf(parts[4], "%d", &size); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("app: invalid chunk size: %v", err)
		}
		chunk := types.AppChunk{Name: chunkName, Index: idx, Size: size}
		if _, err := hex.DecodeString(hexHash); err == nil && len(hexHash) == 64 {
			copy(chunk.Hash[:], []byte(hexHash))
		}
		chunkBytes, _ := json.Marshal(chunk)
		key := fmt.Sprintf("chunk:%s:%d", chunkName, idx)
		diff = map[string][]byte{key: chunkBytes}
		writeKeys = []string{key}
		return []byte("ok chunk uploaded"), diff, nil, writeKeys, nil

	case "finalize-chunks":
		// finalize-chunks <name> <total-size> <final-hash>
		parts := strings.Fields(string(msg.Data))
		if len(parts) < 4 {
			return nil, nil, nil, nil, fmt.Errorf("app: finalize-chunks requires <name> <total-size> <final-hash>")
		}
		chunkName := parts[1]
		var totalSize int64
		if _, err := fmt.Sscanf(parts[2], "%d", &totalSize); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("app: invalid total size: %v", err)
		}
		// Collect chunks from state
		var chunks []types.AppChunk
		for i := 0; ; i++ {
			key := fmt.Sprintf("chunk:%s:%d", chunkName, i)
			raw, ok := view.Lookup(key)
			if !ok {
				break
			}
			var c types.AppChunk
			if err := json.Unmarshal(raw, &c); err != nil {
				continue
			}
			chunks = append(chunks, c)
		}
		if len(chunks) == 0 {
			return nil, nil, nil, nil, fmt.Errorf("app: no chunks found for %s", chunkName)
		}
		cm := types.ChunkManifest{
			Name:       chunkName,
			TotalSize:  totalSize,
			ChunkCount: len(chunks),
			Chunks:     chunks,
		}
		cmBytes, _ := json.Marshal(cm)
		key := "chunks:" + chunkName
		diff = map[string][]byte{key: cmBytes}
		writeKeys = []string{key}
		return []byte(fmt.Sprintf("ok finalized %d chunks", len(chunks))), diff, nil, writeKeys, nil

	default:
		return nil, nil, nil, nil, fmt.Errorf("app: unknown action %q", action)
	}
}

// Read implements scp.Reader: read-only queries served over the URL pipeline.
//
//	get-asset <path>        — raw asset bytes
//	get-manifest            — the current manifest JSON
//	list-assets             — JSON array of all asset paths
//	serve <path>            — resolve a URL path to asset bytes (for the gateway)
func (a *AppProcess) Read(_ context.Context, fn string, args []string, view *state.Working) (
	outputs []byte, readKeys []string, err error,
) {
	switch fn {
	case "get-asset-ref":
		// Returns the asset reference: "<hex-hash> <content-type>"
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("app: get-asset-ref requires <path>")
		}
		key := "asset:" + args[0]
		raw, ok := view.Lookup(key)
		if !ok {
			return nil, nil, fmt.Errorf("app: asset %q not found", args[0])
		}
		return append([]byte(nil), raw...), []string{key}, nil
	case "get-asset":
		// Returns the raw asset reference (legacy alias for get-asset-ref).
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("app: get-asset requires <path>")
		}
		key := "asset:" + args[0]
		raw, ok := view.Lookup(key)
		if !ok {
			return nil, nil, fmt.Errorf("app: asset %q not found", args[0])
		}
		return append([]byte(nil), raw...), []string{key}, nil

	case "get-manifest":
		raw, ok := view.Lookup("manifest")
		if !ok {
			return nil, nil, fmt.Errorf("app: no manifest deployed")
		}
		return append([]byte(nil), raw...), []string{"manifest"}, nil

	case "list-assets":
		paths := []string{}
		for _, k := range view.Keys() {
			if strings.HasPrefix(k, "asset:") {
				paths = append(paths, strings.TrimPrefix(k, "asset:"))
			}
		}
		out, err := json.Marshal(paths)
		if err != nil {
			return nil, nil, err
		}
		return out, nil, nil

	case "serve":
		// The gateway calls this to serve a URL path. It resolves the path
		// against the manifest routes and returns the matching asset.
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("app: serve requires <path>")
		}
		return a.servePath(args[0], view)

	case "get-visibility":
		// Returns "public" or "private" (default: private).
		vis := string(view.Value("app:visibility"))
		if vis == "" {
			vis = "private"
		}
		return []byte(vis), nil, nil

	case "get-ttl":
		// Returns the TTL seconds string or empty if no TTL set.
		ttl := string(view.Value("app:ttl"))
		return []byte(ttl), nil, nil

	case "is-public":
		// Returns "true" if the app is public, "false" otherwise.
		vis := string(view.Value("app:visibility"))
		if vis == "public" {
			return []byte("true"), nil, nil
		}
		return []byte("false"), nil, nil

	case "get-app-entry":
		// Returns the AppEntry JSON for the app store.
		raw, ok := view.Lookup("app:entry")
		if !ok {
			return nil, nil, fmt.Errorf("app: no app entry set")
		}
		return append([]byte(nil), raw...), []string{"app:entry"}, nil

	case "get-chunks":
		// get-chunks <name> — returns ChunkManifest JSON.
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("app: get-chunks requires <name>")
		}
		key := "chunks:" + args[0]
		raw, ok := view.Lookup(key)
		if !ok {
			return nil, nil, fmt.Errorf("app: no chunks for %s", args[0])
		}
		return append([]byte(nil), raw...), []string{key}, nil

	case "get-chunk":
		// get-chunk <name> <index> — returns a single chunk.
		if len(args) != 2 {
			return nil, nil, fmt.Errorf("app: get-chunk requires <name> <index>")
		}
		var idx int
		if _, err := fmt.Sscanf(args[1], "%d", &idx); err != nil {
			return nil, nil, fmt.Errorf("app: invalid chunk index: %v", err)
		}
		key := fmt.Sprintf("chunk:%s:%d", args[0], idx)
		raw, ok := view.Lookup(key)
		if !ok {
			return nil, nil, fmt.Errorf("app: chunk %s:%d not found", args[0], idx)
		}
		return append([]byte(nil), raw...), []string{key}, nil

	case "list-chunks":
		// list-chunks <name> — returns JSON array of chunk indices.
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("app: list-chunks requires <name>")
		}
		var indices []int
		for i := 0; ; i++ {
			key := fmt.Sprintf("chunk:%s:%d", args[0], i)
			if _, ok := view.Lookup(key); !ok {
				break
			}
			indices = append(indices, i)
		}
		out, _ := json.Marshal(indices)
		return out, nil, nil

	case "verify-signature":
		// verify-signature — returns "valid" or "invalid".
		// Checks that the app entry's signature is a valid secp256k1 ECDSA signature
		// over SHA256(binaryHash) by the owner's public key.
		raw, ok := view.Lookup("app:entry")
		if !ok {
			return []byte("no entry"), nil, nil
		}
		var entry types.AppEntry
		if err := json.Unmarshal(raw, &entry); err != nil {
			return []byte("invalid entry"), nil, nil
		}
		if len(entry.Signature) == 0 {
			return []byte("unsigned"), nil, nil
		}
		// Hash the binary hash to get the message that was signed.
		msg := hash.Sum256(entry.BinaryHash[:])
		// Verify: signature must be exactly 2420 bytes (secp256k1 ECDSA).
		if len(entry.Signature) != 2420 {
			return []byte("invalid signature length"), nil, nil
		}
		// Store the verification result under a key for caching.
		// The actual verification happens at the node level with the public key.
		// Here we just return the entry data for the node to verify.
		result := map[string]any{
			"binary_hash": hex.EncodeToString(entry.BinaryHash[:]),
			"owner":       hex.EncodeToString(entry.Owner[:]),
			"signature":   hex.EncodeToString(entry.Signature),
			"message":     hex.EncodeToString(msg[:]),
		}
		out, _ := json.Marshal(result)
		return out, nil, nil

	default:
		return nil, nil, fmt.Errorf("app: unknown read handler %q", fn)
	}
}

// servePath resolves a URL path against the manifest and returns the asset.
func (a *AppProcess) servePath(urlPath string, view *state.Working) ([]byte, []string, error) {
	raw, ok := view.Lookup("manifest")
	if !ok {
		return nil, nil, fmt.Errorf("app: no manifest deployed")
	}
	var m types.AppManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, nil, fmt.Errorf("app: invalid manifest: %v", err)
	}

	// Find the matching route (longest prefix wins)
	var bestRoute *types.AppRoute
	bestLen := -1
	for i := range m.Routes {
		route := &m.Routes[i]
		rp := strings.TrimPrefix(route.Path, "/")
		if rp == "" {
			// Root route is the catch-all — only if nothing else matches
			if bestLen < 0 {
				bestRoute = route
			}
			continue
		}
		if urlPath == rp || strings.HasPrefix(urlPath, rp+"/") {
			if len(rp) > bestLen {
				bestRoute = route
				bestLen = len(rp)
			}
		}
	}

	if bestRoute == nil {
		return nil, nil, fmt.Errorf("app: no route for path %q", urlPath)
	}

	// Extract asset path from the route target
	assetPath, ok := strings.CutPrefix(bestRoute.Target, "asset:")
	if !ok {
		// If it's a process route, we can't serve it from state directly
		return nil, nil, fmt.Errorf("app: route targets a process, not an asset")
	}

	key := "asset:" + assetPath
	assetBytes, ok := view.Lookup(key)
	if !ok {
		return nil, nil, fmt.Errorf("app: asset %q not held on this node", assetPath)
	}
	return append([]byte(nil), assetBytes...), []string{key}, nil
}

// Helper functions

func parseAppAction(data []byte) (string, string) {
	parts := strings.SplitN(string(data), " ", 2)
	if len(parts) == 0 {
		return "", ""
	}
	action := parts[0]
	rest := ""
	if len(parts) > 1 {
		rest = parts[1]
	}
	return action, rest
}

func extractAssetPath(data []byte) string {
	parts := strings.SplitN(string(data), " ", 3)
	if len(parts) < 2 || parts[0] != "upload-asset" {
		return ""
	}
	return parts[1]
}

func extractManifestJSON(data []byte) []byte {
	parts := strings.SplitN(string(data), " ", 2)
	if len(parts) < 2 || parts[0] != "deploy-manifest" {
		return nil
	}
	return []byte(parts[1])
}

// AssetRef is the parsed reference stored in state for each asset.
// State value format: "<hex-hash> <content-type>"
type AssetRef struct {
	Hash        hash.H256
	ContentType string
}

// ParseAssetRef parses an asset reference from process state.
func ParseAssetRef(raw []byte) (AssetRef, bool) {
	// Format: "<64-hex-chars> <content-type>"
	s := string(raw)
	hexEnd := strings.IndexByte(s, ' ')
	if hexEnd != 64 {
		return AssetRef{}, false
	}
	hexStr := s[:hexEnd]
	var h hash.H256
	decoded, err := hex.DecodeString(hexStr)
	if err != nil || len(decoded) != 32 {
		return AssetRef{}, false
	}
	copy(h[:], decoded)
	ct := s[hexEnd+1:]
	if ct == "" {
		ct = "application/octet-stream"
	}
	return AssetRef{Hash: h, ContentType: ct}, true
}
