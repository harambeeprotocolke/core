// The genesis contract: ONE declaration of the core process set.
//
// Everything that needs to know "what is core" reads this table — founding,
// boot verification, the readiness report and the auto-heal core-set checks.
// Before it existed the set was written out in four places (genesis founding,
// found-core API, auto-heal, docs) and they drifted, which is how a mesh could
// report `mother_target=1` for a process that was supposed to be at three.
//
// The set is deliberately small. Core means: state that must be replicated AND
// is nobody's to administer. `apps` was removed (an app keeps its manifest in
// its own process and hns names it); `p2p` escrow is a product deployment, not
// genesis infrastructure.
package node

import (
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
	"github.com/harambeeprotocolke/core/wasmvm"
)

// coreGenesisProcess is one entry of the contract.
type coreGenesisProcess struct {
	// ID is the process id every node must have registered.
	ID string
	// NativeFormat is the format a native runtime serves. Artifact-backed
	// entries run on the shared wasm runtime instead (coreModuleFormat).
	NativeFormat string
	// Artifact, when non-nil, is the bytes this build embeds. The spawn's
	// ModuleID is pinned to their hash, so the code is a chain fact.
	Artifact func() []byte
	// MinMothers is the declared replication floor the autoscaler maintains.
	MinMothers uint8
	// WithMint applies the deterministic genesis token state (token only).
	WithMint bool
}

// coreGenesisContract is the whole core set, in founding order. The vault is
// last: it only ever receives HB that hb already transferred.
var coreGenesisContract = []coreGenesisProcess{
	{ID: scp.GenesisTokenID, NativeFormat: scp.ModuleFormatToken, MinMothers: types.DefaultCoreMinMothers, WithMint: true},
	{ID: "hns", NativeFormat: types.ModuleFormatHNS, Artifact: wasmvm.HNSModuleBytes, MinMothers: types.DefaultCoreMinMothers},
	{ID: "gateway", NativeFormat: types.ModuleFormatGateway, Artifact: wasmvm.GatewayModuleBytes, MinMothers: types.DefaultCoreMinMothers},
	{ID: scp.StakeVaultID, NativeFormat: scp.ModuleFormatStakeVault, MinMothers: types.DefaultCoreMinMothers},
}

// coreProcessIDs lists the core genesis processes in founding order (the
// contract's ids, in order).
var coreProcessIDs = func() []string {
	ids := make([]string, 0, len(coreGenesisContract))
	for _, e := range coreGenesisContract {
		ids = append(ids, e.ID)
	}
	return ids
}()

// coreModuleArtifacts maps an artifact-backed core process to the bytes its
// spawn must name.
var coreModuleArtifacts = func() map[string]func() []byte {
	m := make(map[string]func() []byte, len(coreGenesisContract))
	for _, e := range coreGenesisContract {
		if e.Artifact != nil {
			m[e.ID] = e.Artifact
		}
	}
	return m
}()

// CoreProtocolID is the identity of the core protocol THIS CHAIN runs: a hash
// over every core process's (id, execution format, pinned module id). Two
// nodes that agree on core state must produce the same id, and a node whose
// binary cannot serve that pin produces a different one — or no id at all.
//
// This is deliberately DERIVED from the chain records rather than stored as a
// version number. A stored number is an assertion that can drift from the
// bytes it claims to describe; the hash cannot. It is what makes "your nodes
// are running different hns builds" a fact an operator can compare, instead of
// an error discovered at execution time on one process.
func (n *Node) CoreProtocolID() (hash.H256, bool) {
	parts := make([]string, 0, len(coreGenesisContract))
	for _, e := range coreGenesisContract {
		p, ok := n.Engine.GetProcess(e.ID)
		if !ok {
			return hash.H256{}, false
		}
		parts = append(parts, e.ID+"|"+p.ModuleFormat+"|"+hex.EncodeToString(p.ModuleID[:]))
	}
	sort.Strings(parts)
	return hash.Sum256([]byte(strings.Join(parts, "\n"))), true
}

// ExpectedCoreProtocolID is the id this BINARY would produce: the format it
// would run and the artifact it embeds. Comparing it to CoreProtocolID is the
// node's own answer to "can I serve the chain I am on".
func ExpectedCoreProtocolID() hash.H256 {
	parts := make([]string, 0, len(coreGenesisContract))
	for _, e := range coreGenesisContract {
		var id hash.H256
		if e.Artifact != nil {
			id = hash.Sum256(e.Artifact())
		}
		parts = append(parts, e.ID+"|"+coreModuleFormat(e.ID, e.NativeFormat)+"|"+hex.EncodeToString(id[:]))
	}
	sort.Strings(parts)
	return hash.Sum256([]byte(strings.Join(parts, "\n")))
}

// strictGenesis reports whether founding is operator-gated. In that mode a
// node refuses to found core processes unless HB_ALLOW_GENESIS=1, so a
// partitioned production node cannot silently create a competing hns/hb.
func strictGenesis() bool {
	v := os.Getenv("HB_STRICT_GENESIS")
	return v == "1" || v == "true"
}

// genesisFoundingAllowed is the gate checked before every founding spawn.
func genesisFoundingAllowed() error {
	if !strictGenesis() {
		return nil
	}
	if v := os.Getenv("HB_ALLOW_GENESIS"); v == "1" || v == "true" {
		return nil
	}
	return fmt.Errorf("refusing to found core processes: HB_STRICT_GENESIS is set and HB_ALLOW_GENESIS is not — " +
		"a node must join an existing mesh (or an operator must explicitly allow founding)")
}

// VerifyCoreContract is the boot assertion: every core process in the contract
// is registered, runs the format the contract declares, and declares the
// contract's replication floor. A node that disagrees refuses to boot instead
// of serving a mesh it cannot rebuild.
//
// The pinned module hash is checked too, but its failure is reported as a
// warning rather than a boot abort: a joining node legitimately reaches boot
// before the module pull has fetched the pinned bytes, and refusing there
// would turn every join into a race. The resolver still refuses to execute a
// process whose bytes it does not have, so the wrong module is never run.
func (n *Node) VerifyCoreContract() error {
	var problems []string
	for _, e := range coreGenesisContract {
		p, ok := n.Engine.GetProcess(e.ID)
		if !ok {
			problems = append(problems, fmt.Sprintf("core process %q is missing (chain not synced or set mismatch)", e.ID))
			continue
		}
		if want := coreModuleFormat(e.ID, e.NativeFormat); p.ModuleFormat != want {
			problems = append(problems, fmt.Sprintf("core process %q runs format %q, contract declares %q", e.ID, p.ModuleFormat, want))
		}
		// min_mothers=0 is the legacy encoding of "not declared": meshes
		// founded before the field existed carry 0 and must keep booting. A
		// NONZERO value that disagrees is a real set mismatch (someone
		// weakened the floor) and aborts.
		if p.MinMothers == 0 {
			log.Printf("node %s: core process %q carries no declared min_mothers (legacy record) — using the contract's %d",
				n.ID, e.ID, e.MinMothers)
		} else if p.MinMothers != e.MinMothers {
			problems = append(problems, fmt.Sprintf("core process %q declares min_mothers=%d, contract declares %d", e.ID, p.MinMothers, e.MinMothers))
		}
		if e.Artifact == nil {
			continue
		}
		wantID := hash.Sum256(e.Artifact())
		if p.ModuleID == wantID {
			continue
		}
		// A different pinned hash is an upgrade boundary, not automatically a
		// fork: it is fine as long as this node can obtain those exact bytes.
		if _, err := n.FetchModule(p.ModuleID); err == nil {
			log.Printf("node %s: core process %q pins module %x (this build embeds %x) — serving the pinned artifact from the module store",
				n.ID, e.ID, p.ModuleID[:8], wantID[:8])
			continue
		}
		log.Printf("node %s: WARNING core process %q pins module %x but this build embeds %x and the store does not have it — "+
			"the process will refuse to execute until the artifact is fetched",
			n.ID, e.ID, p.ModuleID[:8], wantID[:8])
	}
	if len(problems) > 0 {
		return fmt.Errorf("genesis contract violated (%d problem(s)): %v", len(problems), problems)
	}
	// One comparable token for the whole set. A difference here is an upgrade
	// boundary (this build cannot execute what the chain pins) and is reported
	// by every node, so an operator can diff the mesh instead of guessing which
	// node runs stale code.
	if chainID, ok := n.CoreProtocolID(); ok {
		if want := ExpectedCoreProtocolID(); chainID != want {
			log.Printf("node %s: core protocol id %x (chain) != %x (this build) — a core artifact was rebuilt; nodes must be upgraded together or the pinned bytes fetched",
				n.ID, chainID[:8], want[:8])
		}
	}
	return nil
}

// ProtocolStatus reports the chain's core protocol id, this build's expected
// id, and whether they agree. Agreement is necessary but not sufficient for a
// healthy node (replication matters too); disagreement means the node is
// running code the chain does not pin.
func (n *Node) ProtocolStatus() (chain hash.H256, expected hash.H256, ok bool, known bool) {
	expected = ExpectedCoreProtocolID()
	chain, known = n.CoreProtocolID()
	if !known {
		return hash.H256{}, expected, false, false
	}
	return chain, expected, chain == expected, true
}
