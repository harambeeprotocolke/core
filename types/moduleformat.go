package types

// Module format constants — shared between core and app processes.
// Each constant is the versioned identifier a process declares in its
// ModuleFormat field; the SCP engine uses it to look up the right VM.

// Core built-in formats (always registered by the node).
const (
	// ModuleFormatKV is the generic key-value process format.
	ModuleFormatKV = "harambee.core.kv.0.0.0"
	// ModuleFormatRegistry is the package/module registry (SDD §20).
	ModuleFormatRegistry = "harambee.core.registry.0.0.0"
	// ModuleFormatHNS is the human-readable name system (SDD §21).
	ModuleFormatHNS = "harambee.core.hns.0.0.0"
	// ModuleFormatWasm is the WASM runtime (Phase 8).
	ModuleFormatWasm = "harambee.core.wasm.0.0.0"
	// ModuleFormatAdd is the native "add" compute process — the minimal
	// verifiable-computation demo module (mother executes, children attest).
	ModuleFormatAdd = "harambee.core.add.0.0.0"
)

// App-specific formats (registered by harambee-apps, not core).
const (
	// ModuleFormatApps is the serverless app registry (SDD §20).
	ModuleFormatApps = "harambee.core.apps.0.0.0"
	// ModuleFormatExplorer is the chain explorer (SDD §20).
	ModuleFormatExplorer = "harambee.core.explorer.0.0.0"
	// ModuleFormatSSR is the server-side rendering runtime (HarambeeHub).
	ModuleFormatSSR = "harambee.core.ssr.0.0.0"
	// ModuleFormatGateway is the phone read gateway registry (SDD §21.6).
	ModuleFormatGateway = "harambee.core.gateway.0.0.0"
	// ModuleFormatOccupyKenya is the Kenya government data process.
	ModuleFormatOccupyKenya = "harambee.core.occupykenya.0.0.0"
	// ModuleFormatAppProcess is the app-as-process format (each deployed
	// app is its own SCP process with a mother set).
	ModuleFormatAppProcess = "harambee.core.appprocess.0.0.0"
)
