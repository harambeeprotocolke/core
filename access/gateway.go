package access

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/network"
	"github.com/harambeeprotocolke/core/scp"
)

// GatewayBackend extends Backend with direct SCP engine access for
// system-level gateway operations that bypass mempool signature checks.
// Phone gateways are network infrastructure, not user transactions —
// their registration and heartbeat are system commands, not signed txs.
type GatewayBackend interface {
	Backend
	// ExecuteGateway runs a message directly against the gateway process
	// on the SCP engine, bypassing mempool admission (signature-free
	// system operations).
	ExecuteGateway(data string) (string, error)
}

// GatewayAPI provides HTTP endpoints for phone read gateways (SDD §21.6):
// registration, heartbeat, usage reporting, and reward claims.
type GatewayAPI struct {
	backend GatewayBackend
}

// NewGatewayAPI creates a GatewayAPI over a backend.
func NewGatewayAPI(b GatewayBackend) *GatewayAPI {
	return &GatewayAPI{backend: b}
}

// Register mounts the gateway HTTP endpoints.
func (g *GatewayAPI) Register(register func(pattern string, h func(w http.ResponseWriter, r *http.Request))) {
	register("/api/v1/gateway/register", g.handleRegister)
	register("/api/v1/gateway/heartbeat", g.handleHeartbeat)
	register("/api/v1/gateway/report-usage", g.handleReportUsage)
	register("/api/v1/gateway/claim", g.handleClaim)
	register("/api/v1/gateway/topup", g.handleTopupPool)
	register("/api/v1/gateway/status", g.handleStatus)
	register("/api/v1/gateway/list", g.handleList)
	// Fiat withdrawals / P2P moved out of core (W4): the vault process owns
	// deposit/withdraw orders; the frontends (Vite app, phone) drive
	// providers client-side and finalize via signed vault ops.
}

// ── helpers ──────────────────────────────────────────────────────────

// gatewayProcess is the gateway registry's process id (SDD §21.8). The
// registry logic is an embedded wasm module; its records live in this
// process's state.
const gatewayProcess = "gateway"

// gwRead runs one of the gateway module's read handlers (gateway / usage /
// rewards / pool / list) through the access backend. Node.ReadProcess
// forwards the read one hop to the registry's primary mother when this node
// does not replicate the gateway (decision D1), so every node answers the
// same way — the access layer must never assume local gateway state.
func gwRead(b Backend, fn string, args ...string) ([]byte, error) {
	out, _, _, _, err := b.ReadProcess(gatewayProcess, fn, args)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ledgerBalance reads an address's HB balance (mHB) from the genesis token
// ledger ("hb" process). Returns (0,false) only when the ledger is absent.
func (g *GatewayAPI) ledgerBalance(addr string) (uint64, bool) {
	st, ok := g.backend.State(scp.GenesisTokenID)
	if !ok {
		return 0, false
	}
	raw, ok := st["bal:"+strings.ToLower(addr)]
	if !ok {
		return 0, true
	}
	bi, ok := new(big.Int).SetString(strings.TrimSpace(string(raw)), 10)
	if !ok {
		return 0, true
	}
	if !bi.IsUint64() {
		return math.MaxUint64, true
	}
	return bi.Uint64(), true
}

// resolveNameOwner resolves an HNS name to its owner wallet address.
func (g *GatewayAPI) resolveNameOwner(name string) (string, error) {
	st, ok := g.backend.State("hns")
	if !ok {
		return "", fmt.Errorf("name registry not found")
	}
	raw, ok := st["n:"+name]
	if !ok {
		return "", fmt.Errorf("name %q not registered", name)
	}
	var rec struct {
		Owner json.RawMessage `json:"owner"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return "", fmt.Errorf("name %q: bad record", name)
	}
	owner := ownerToHex(rec.Owner)
	if owner == "" {
		return "", fmt.Errorf("name %q has no owner address", name)
	}
	return owner, nil
}

// ownerToHex accepts both JSON forms of an address field: a quoted hex
// string, or the default [32]byte JSON array of numbers.
func ownerToHex(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "\"") {
		var h string
		if json.Unmarshal(raw, &h) == nil && isHexAddress(strings.ToLower(h)) {
			return strings.ToLower(h)
		}
		return ""
	}
	var arr []byte
	if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
		return hex.EncodeToString(arr)
	}
	return ""
}

// isHexAddress reports whether s is a 16- or 32-byte hex address.
func isHexAddress(s string) bool {
	if len(s) != 32 && len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// handleRegister registers a new phone read gateway.
// POST /api/v1/gateway/register
// Body: {"address": "gw1", "url": "https://phone1.hb"}
func (g *GatewayAPI) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Address string `json:"address"`
		URL     string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Address == "" || req.URL == "" {
		http.Error(w, "address and url required", http.StatusBadRequest)
		return
	}

	// Execute directly on the SCP engine (system-level, no signature required).
	data := fmt.Sprintf("register %s %s", req.Address, req.URL)
	output, err := g.backend.ExecuteGateway(data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok", "address": req.Address, "result": output})
}

// handleHeartbeat proves a gateway is online.
// POST /api/v1/gateway/heartbeat
// Body: {"address": "gw1"}
func (g *GatewayAPI) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Address string `json:"address"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Address == "" {
		http.Error(w, "address required", http.StatusBadRequest)
		return
	}

	data := fmt.Sprintf("heartbeat %s", req.Address)
	output, err := g.backend.ExecuteGateway(data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok", "address": req.Address, "result": output})
}

// handleReportUsage reports data served by a gateway.
// POST /api/v1/gateway/report-usage
// Body: {"address": "gw1", "bytesServed": 1024, "requestsServed": 5}
func (g *GatewayAPI) handleReportUsage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Address        string `json:"address"`
		BytesServed    uint64 `json:"bytesServed"`
		RequestsServed uint64 `json:"requestsServed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Address == "" {
		http.Error(w, "address required", http.StatusBadRequest)
		return
	}

	bytesServed := req.BytesServed
	// Apply abuse-detection reward multipliers: datacenter (VPS) IPs and
	// duplicate IPs earn reduced rewards. Tagging is non-blocking, but the
	// reported usage (which drives rewards) is scaled down.
	if rec, err := GetGatewayRecord(g.backend, req.Address); err == nil && rec != nil {
		ip := network.NodeIP(rec.URL)
		if ip != "" {
			mult := 1.0
			if network.IsDatacenterIP(ip) {
				mult = 0.5
				if v := strings.TrimSpace(os.Getenv("HB_DATACENTER_REWARD_MULT")); v != "" {
					if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 {
						mult = f
					}
				}
			}
			// Duplicate IP: count gateways sharing this IP.
			dupCount := 0
			if listRaw, err := gwRead(g.backend, "list"); err == nil {
				var addrs []string
				if json.Unmarshal(listRaw, &addrs) == nil {
					for _, a := range addrs {
						if r2, err := GetGatewayRecord(g.backend, a); err == nil && r2 != nil && network.NodeIP(r2.URL) == ip {
							dupCount++
						}
					}
				}
			}
			if dupCount > 1 {
				dm := 0.7
				if v := strings.TrimSpace(os.Getenv("HB_DUPLICATE_IP_REWARD_MULT")); v != "" {
					if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 {
						dm = f
					}
				}
				mult *= dm
			}
			if mult != 1.0 {
				bytesServed = uint64(float64(bytesServed) * mult)
			}
		}
	}
	usageJSON := fmt.Sprintf(`{"bytesServed":%d,"requestsServed":%d}`, bytesServed, req.RequestsServed)
	data := fmt.Sprintf("report-usage %s %s", req.Address, usageJSON)
	output, err := g.backend.ExecuteGateway(data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok", "result": output})
}

// handleClaim claims accumulated rewards.
// POST /api/v1/gateway/claim
// Body: {"address": "gw1"}
func (g *GatewayAPI) handleClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Address string `json:"address"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Address == "" {
		http.Error(w, "address required", http.StatusBadRequest)
		return
	}

	data := fmt.Sprintf("claim %s", req.Address)
	output, err := g.backend.ExecuteGateway(data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok", "address": req.Address, "result": output})
}

// handleTopupPool adds tokens to the Read Pool.
// POST /api/v1/gateway/topup
// Body: {"amount": 1000000}
func (g *GatewayAPI) handleTopupPool(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Amount uint64 `json:"amount"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Amount == 0 {
		http.Error(w, "amount required", http.StatusBadRequest)
		return
	}

	data := fmt.Sprintf("topup-pool %d", req.Amount)
	output, err := g.backend.ExecuteGateway(data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"status": "ok", "result": output, "amount": req.Amount})
}

// handleStatus returns a gateway's status.
// GET /api/v1/gateway/status?address=gw1
func (g *GatewayAPI) handleStatus(w http.ResponseWriter, r *http.Request) {
	address := r.URL.Query().Get("address")
	if address == "" {
		http.Error(w, "address required", http.StatusBadRequest)
		return
	}

	raw, err := gwRead(g.backend, "gateway", address)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			http.Error(w, "gateway not found", http.StatusNotFound)
			return
		}
		http.Error(w, "gateway registry unavailable: "+err.Error(), http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

// handleList returns all registered gateways with pool and usage stats.
// GET /api/v1/gateway/list
func (g *GatewayAPI) handleList(w http.ResponseWriter, r *http.Request) {
	// The module's list handler returns the registered addresses (bare
	// gw:<address> records only — epoch/settlement keys are excluded), and
	// each record is read through its own proof-carrying handler. This is
	// what makes the list work on a node that does not mother the gateway:
	// each read forwards one hop to the primary mother (decision D1).
	rawAddrs, err := gwRead(g.backend, "list")
	if err != nil {
		http.Error(w, "gateway registry unavailable: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	var addresses []string
	if err := json.Unmarshal(rawAddrs, &addresses); err != nil {
		http.Error(w, "gateway registry returned a malformed list", http.StatusBadGateway)
		return
	}

	gateways := make([]GatewayListEntry, 0, len(addresses))
	var totalBytes, totalRequests uint64
	var activeCount int
	for _, addr := range addresses {
		recRaw, err := gwRead(g.backend, "gateway", addr)
		if err != nil {
			continue // a record that vanished between list and read is skipped
		}
		var entry GatewayListEntry
		if err := json.Unmarshal(recRaw, &entry.GatewayRecord); err != nil || entry.URL == "" {
			continue // settlement bookkeeping is not a gateway record
		}
		entry.Address = addr
		if entry.Active {
			activeCount++
		}
		if usageRaw, err := gwRead(g.backend, "usage", addr); err == nil {
			var usage UsageRecord
			if json.Unmarshal(usageRaw, &usage) == nil {
				entry.BytesServed = usage.BytesServed
				entry.RequestsServed = usage.RequestsServed
				totalBytes += usage.BytesServed
				totalRequests += usage.RequestsServed
			}
		}
		if rewardRaw, err := gwRead(g.backend, "rewards", addr); err == nil {
			_ = json.Unmarshal(rewardRaw, &entry.Rewards)
		}
		gateways = append(gateways, entry)
	}

	var pool uint64
	if poolRaw, err := gwRead(g.backend, "pool"); err == nil {
		_ = json.Unmarshal(poolRaw, &pool)
	}

	resp := GatewayListResponse{
		Gateways:      gateways,
		Count:         len(gateways),
		ActiveCount:   activeCount,
		Pool:          pool,
		TotalBytes:    totalBytes,
		TotalRequests: totalRequests,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// ReadGatewayState reads one gateway registry key through the module's read
// handlers. It is a convenience for callers that already hold a state key;
// unknown keys (epoch/settlement bookkeeping) are not exposed.
func ReadGatewayState(b Backend, key string) ([]byte, error) {
	switch {
	case key == "gw:pool":
		return gwRead(b, "pool")
	case strings.HasPrefix(key, "gw:usage:"):
		return gwRead(b, "usage", strings.TrimPrefix(key, "gw:usage:"))
	case strings.HasPrefix(key, "gw:rewards:"):
		return gwRead(b, "rewards", strings.TrimPrefix(key, "gw:rewards:"))
	case strings.HasPrefix(key, "gw:") && !strings.Contains(strings.TrimPrefix(key, "gw:"), ":") && key != "gw:poolmark":
		return gwRead(b, "gateway", strings.TrimPrefix(key, "gw:"))
	default:
		return nil, fmt.Errorf("gateway: unsupported state key %q", key)
	}
}

// GetGatewayPool returns the Read Pool balance.
func GetGatewayPool(b Backend) (uint64, error) {
	raw, err := gwRead(b, "pool")
	if err != nil {
		return 0, err
	}
	var pool uint64
	if err := json.Unmarshal(raw, &pool); err != nil {
		return 0, err
	}
	return pool, nil
}

// GetGatewayRewards returns a gateway's reward balance.
func GetGatewayRewards(b Backend, address string) (uint64, error) {
	raw, err := gwRead(b, "rewards", address)
	if err != nil {
		if strings.Contains(err.Error(), "no rewards") {
			return 0, nil // never earned — the old missing-key answer
		}
		return 0, err
	}
	var rewards uint64
	if err := json.Unmarshal(raw, &rewards); err != nil {
		return 0, err
	}
	return rewards, nil
}

// GatewayListEntry is a single gateway in the list response.
type GatewayListEntry struct {
	GatewayRecord
	BytesServed    uint64 `json:"bytesServed"`
	RequestsServed uint64 `json:"requestsServed"`
	Rewards        uint64 `json:"rewards"`
}

// GatewayListResponse is the response for GET /api/v1/gateway/list.
type GatewayListResponse struct {
	Gateways      []GatewayListEntry `json:"gateways"`
	Count         int                `json:"count"`
	ActiveCount   int                `json:"activeCount"`
	Pool          uint64             `json:"pool"`
	TotalBytes    uint64             `json:"totalBytes"`
	TotalRequests uint64             `json:"totalRequests"`
}

// GatewayRecord is a registered phone read gateway.
type GatewayRecord struct {
	Address       string `json:"address"`
	URL           string `json:"url"`
	RegisteredAt  int64  `json:"registeredAt"`
	LastHeartbeat int64  `json:"lastHeartbeat"`
	Stake         uint64 `json:"stake"`
	Active        bool   `json:"active"`
}

// GetGatewayRecord returns a gateway's registration record.
func GetGatewayRecord(b Backend, address string) (*GatewayRecord, error) {
	raw, err := gwRead(b, "gateway", address)
	if err != nil {
		return nil, fmt.Errorf("gateway %s not found: %w", address, err)
	}
	var record GatewayRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, err
	}
	return &record, nil
}

// UsageRecord tracks data served by a gateway.
type UsageRecord struct {
	BytesServed    uint64 `json:"bytesServed"`
	RequestsServed uint64 `json:"requestsServed"`
	LastClaimAt    int64  `json:"lastClaimAt"`
}

// GetGatewayUsage returns a gateway's usage record.
func GetGatewayUsage(b Backend, address string) (*UsageRecord, error) {
	raw, err := gwRead(b, "usage", address)
	if err != nil {
		return nil, fmt.Errorf("usage not found for %s: %w", address, err)
	}
	var usage UsageRecord
	if err := json.Unmarshal(raw, &usage); err != nil {
		return nil, err
	}
	return &usage, nil
}

// HashAddr converts an address string to a hash.H256.
func HashAddr(addr string) hash.H256 {
	return hash.Sum256([]byte(addr))
}
