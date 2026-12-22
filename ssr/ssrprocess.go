// Package ssr implements the optional server-side rendering runtime.
// It runs compiled Next.js/Vite output via goja and implements the vm
// contracts, keeping the JS engine out of the core consensus package.
package ssr

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dop251/goja"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// ModuleFormatSSR is the module format for the server-side rendering process.
// It runs compiled Next.js/Vite output via the goja JS engine, enabling full
// SSR on harambee — beyond what Arweave can do.
const ModuleFormatSSR = "harambee.core.ssr.0.0.0"

// SSRProcess is a serverless rendering runtime: it receives HTTP-style
// requests, loads the target component from its state (compiled JS), executes
// it via goja, and returns rendered HTML. State keys:
//
//	component:<path>  — compiled JS module (e.g. "component:pages/index")
//	config:<app>      — app configuration JSON
//	style:<path>      — CSS associated with the component
type SSRProcess struct{}

// NewSSRProcess returns an SSRProcess instance.
func NewSSRProcess() *SSRProcess { return &SSRProcess{} }

// Declare implements scp.Declarer: the SSR process writes to specific
// component/config keys based on the message action.
func (s *SSRProcess) Declare(msg types.Message) []string {
	parts := strings.SplitN(string(msg.Data), " ", 3)
	if len(parts) < 2 {
		return nil
	}
	switch parts[0] {
	case "render":
		// render <path> <props-json> — read-only, no state write
		return nil
	case "set-component":
		// set-component <path> <js-code> — writes component:<path>
		if len(parts) == 3 {
			return []string{"component:" + parts[1]}
		}
		return nil
	case "set-config":
		// set-config <app> <config-json> — writes config:<app>
		if len(parts) == 3 {
			return []string{"config:" + parts[1]}
		}
		return nil
	case "set-style":
		// set-style <path> <css-code> — writes style:<path>
		if len(parts) == 3 {
			return []string{"style:" + parts[1]}
		}
		return nil
	case "setfeepolicy", "topup":
		return nil
	default:
		return nil
	}
}

// ValidateMessage implements scp.Validator: statically rejects messages that
// could never execute.
func (s *SSRProcess) ValidateMessage(msg types.Message) error {
	parts := strings.SplitN(string(msg.Data), " ", 3)
	if len(parts) == 0 || parts[0] == "" {
		return fmt.Errorf("ssr: empty message")
	}
	switch parts[0] {
	case "render":
		if len(parts) < 2 {
			return fmt.Errorf("ssr: render requires <path>")
		}
		return nil
	case "set-component":
		if len(parts) < 3 {
			return fmt.Errorf("ssr: set-component requires <path> <js-code>")
		}
		return nil
	case "set-config":
		if len(parts) < 3 {
			return fmt.Errorf("ssr: set-config requires <app> <config-json>")
		}
		return nil
	case "set-style":
		if len(parts) < 3 {
			return fmt.Errorf("ssr: set-style requires <path> <css>")
		}
		return nil
	case "setfeepolicy", "topup":
		return nil
	default:
		return fmt.Errorf("ssr: unknown action %q", parts[0])
	}
}

// Exec implements VM. The SSR process supports:
//
//	render <path> [<props-json>]     — render a component, return HTML
//	set-component <path> <js-code>   — register a compiled JS module
//	set-config <app> <config-json>   — register app configuration
//	set-style <path> <css>           — register component CSS
//
// The render action is the core: it loads the compiled JS component from
// state, executes it via goja with the provided props, and returns the
// rendered HTML string. This enables full SSR on harambee.
func (s *SSRProcess) Exec(_ context.Context, msg types.Message, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	parts := strings.SplitN(string(msg.Data), " ", 3)
	if len(parts) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("ssr: empty message")
	}

	switch parts[0] {
	case "render":
		return s.execRender(parts, view)
	case "set-component":
		return s.execSetComponent(parts, view)
	case "set-config":
		return s.execSetConfig(parts, view)
	case "set-style":
		return s.execSetStyle(parts, view)
	default:
		return nil, nil, nil, nil, fmt.Errorf("ssr: unknown action %q", parts[0])
	}
}

// execRender loads a compiled JS component from state, executes it via goja,
// and returns the rendered HTML. This is the core SSR pathway.
func (s *SSRProcess) execRender(parts []string, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	if len(parts) < 2 {
		return nil, nil, nil, nil, fmt.Errorf("ssr: render requires <path>")
	}

	componentPath := parts[1]
	stateKey := "component:" + componentPath

	// Read the compiled JS from state
	jsCode, ok := view.Lookup(stateKey)
	if !ok {
		return nil, nil, nil, nil, fmt.Errorf("ssr: component %q not found", componentPath)
	}
	readKeys = []string{stateKey}

	// Parse optional props JSON
	propsJSON := "{}"
	if len(parts) == 3 {
		propsJSON = parts[2]
	}

	// Render via goja
	html, err := renderWithGoja(string(jsCode), propsJSON, view, componentPath)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("ssr: render failed: %w", err)
	}

	return []byte(html), nil, readKeys, nil, nil
}

// ssrRenderTimeout bounds one component render. Exec runs on the engine's
// apply path, so untrusted component code must never be able to spin
// forever: goja's interrupt mechanism aborts the script and the caller gets
// a normal execution error (the message fails; the node keeps serving).
const ssrRenderTimeout = time.Second

// renderWithGoja executes compiled Next.js/Vite output via the goja JS engine.
// The JS module must export a default function that accepts props and returns
// an HTML string (the React server component convention).
//
// W6-M4 decision: goja STAYS. The render action declares no writes (read-only,
// diff nil), so JS output can never fork committed state — the reason to
// keep is a real SSR surface without a chain determinism burden. The reason
// to harden rather than trust it is that exec runs under the engine's apply
// path; the interrupt deadline below makes an accidental or hostile infinite
// loop a bounded failed log instead of a stuck node.
func renderWithGoja(jsCode, propsJSON string, view *state.Working, componentPath string) (string, error) {
	vm := goja.New()

	// Inject fetch-like helpers for data loading
	vm.Set("fetchData", func(call goja.FunctionCall) goja.Value {
		// Placeholder for data fetching — processes can read their own state
		key := call.Argument(0).String()
		if val, ok := view.Lookup(key); ok {
			return vm.ToValue(string(val))
		}
		return goja.Undefined()
	})

	// Inject a renderToString helper for nested components
	vm.Set("renderToString", func(call goja.FunctionCall) goja.Value {
		// Simple component rendering — accepts tag, props, children
		if len(call.Arguments) < 1 {
			return vm.ToValue("")
		}
		tag := call.Argument(0).String()
		props := map[string]interface{}{}
		if len(call.Arguments) > 1 {
			if p, ok := call.Argument(1).Export().(map[string]interface{}); ok {
				props = p
			}
		}

		// Build HTML element. Sort attribute names: Go map iteration is
		// randomized, so the unsorted form rendered the same component with
		// different byte output on different nodes/runs. Output is not state,
		// but a stable render is what makes SSR testable and cacheable.
		var sb strings.Builder
		sb.WriteString("<")
		sb.WriteString(tag)
		attrKeys := make([]string, 0, len(props))
		for k := range props {
			if k == "children" {
				continue
			}
			attrKeys = append(attrKeys, k)
		}
		sort.Strings(attrKeys)
		for _, k := range attrKeys {
			sb.WriteString(fmt.Sprintf(" %s=\"%v\"", k, props[k]))
		}
		sb.WriteString(">")
		if children, ok := props["children"]; ok {
			sb.WriteString(fmt.Sprintf("%v", children))
		}
		sb.WriteString("</")
		sb.WriteString(tag)
		sb.WriteString(">")
		return vm.ToValue(sb.String())
	})

	// Execute the component code to define functions, then call render()
	// The component code may define: function render(props),
	// module.exports = {...}, or default export
	renderScript := fmt.Sprintf(`
(function() {
	var props = %s;
	var html = "";
	try {
		// Execute the component code to populate the scope
		%s
		// Look for render function in scope or as module.exports
		if (typeof render === 'function') {
			html = render(props);
		} else if (typeof module !== 'undefined' && module.exports && typeof module.exports === 'function') {
			html = module.exports(props);
		} else if (typeof module !== 'undefined' && module.exports && typeof module.exports.default === 'function') {
			html = module.exports.default(props);
		} else if (typeof exports !== 'undefined' && typeof exports.default === 'function') {
			html = exports.default(props);
		} else {
			html = "<!-- SSR error: no render function found -->";
		}
	} catch(e) {
		html = "<!-- SSR error: " + e.message + " -->";
	}
	return html;
})()
`, propsJSON, jsCode)

	var timedOut atomic.Bool
	timer := time.AfterFunc(ssrRenderTimeout, func() {
		timedOut.Store(true)
		vm.Interrupt("ssr: render timed out")
	})
	val, err := vm.RunString(renderScript)
	timer.Stop()
	if err != nil {
		if timedOut.Load() {
			return "", fmt.Errorf("ssr: render timed out after %s", ssrRenderTimeout)
		}
		return "", fmt.Errorf("goja: %w", err)
	}

	return val.String(), nil
}

// execSetComponent stores a compiled JS module in state.
func (s *SSRProcess) execSetComponent(parts []string, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	if len(parts) < 3 {
		return nil, nil, nil, nil, fmt.Errorf("ssr: set-component requires <path> <js-code>")
	}
	key := "component:" + parts[1]
	writeKeys = []string{key}
	diff = map[string][]byte{key: []byte(parts[2])}
	return []byte("ok " + key), diff, nil, writeKeys, nil
}

// execSetConfig stores app configuration in state.
func (s *SSRProcess) execSetConfig(parts []string, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	if len(parts) < 3 {
		return nil, nil, nil, nil, fmt.Errorf("ssr: set-config requires <app> <config-json>")
	}
	key := "config:" + parts[1]
	writeKeys = []string{key}
	diff = map[string][]byte{key: []byte(parts[2])}
	return []byte("ok " + key), diff, nil, writeKeys, nil
}

// execSetStyle stores CSS in state.
func (s *SSRProcess) execSetStyle(parts []string, view *state.Working) (
	outputs []byte, diff map[string][]byte, readKeys, writeKeys []string, err error,
) {
	if len(parts) < 3 {
		return nil, nil, nil, nil, fmt.Errorf("ssr: set-style requires <path> <css>")
	}
	key := "style:" + parts[1]
	writeKeys = []string{key}
	diff = map[string][]byte{key: []byte(parts[2])}
	return []byte("ok " + key), diff, nil, writeKeys, nil
}

// Read implements scp.Reader (SDD §17.4 Tier-2 computed reads): read-only
// handlers served over the URL pipeline.
//
//	render <path> [<props-json>]  — render a component (GET)
//	style <path>                  — get CSS for a component
//	config <app>                  — get app config
//	components                    — list all registered components
func (s *SSRProcess) Read(_ context.Context, fn string, args []string, view *state.Working) (outputs []byte, readKeys []string, err error) {
	switch fn {
	case "render":
		if len(args) < 1 {
			return nil, nil, fmt.Errorf("ssr: render requires <path>")
		}
		componentPath := args[0]
		stateKey := "component:" + componentPath
		jsCode, ok := view.Lookup(stateKey)
		if !ok {
			return nil, nil, fmt.Errorf("ssr: component %q not found", componentPath)
		}
		readKeys = []string{stateKey}

		propsJSON := "{}"
		if len(args) >= 2 {
			propsJSON = args[1]
		}

		html, err := renderWithGoja(string(jsCode), propsJSON, view, componentPath)
		if err != nil {
			return nil, nil, fmt.Errorf("ssr: render failed: %w", err)
		}
		return []byte(html), readKeys, nil

	case "style":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("ssr: style requires <path>")
		}
		key := "style:" + args[0]
		v, ok := view.Lookup(key)
		if !ok {
			return nil, nil, fmt.Errorf("ssr: style %q not found", args[0])
		}
		return append([]byte(nil), v...), []string{key}, nil

	case "config":
		if len(args) != 1 {
			return nil, nil, fmt.Errorf("ssr: config requires <app>")
		}
		key := "config:" + args[0]
		v, ok := view.Lookup(key)
		if !ok {
			return nil, nil, fmt.Errorf("ssr: config %q not found", args[0])
		}
		return append([]byte(nil), v...), []string{key}, nil

	case "components":
		prefix := "component:"
		var names []string
		for _, k := range view.Keys() {
			if strings.HasPrefix(k, prefix) {
				names = append(names, strings.TrimPrefix(k, prefix))
			}
		}
		sort.Strings(names)
		out, err := json.Marshal(names)
		if err != nil {
			return nil, nil, err
		}
		// Read all component keys
		for _, n := range names {
			readKeys = append(readKeys, prefix+n)
		}
		return out, readKeys, nil

	default:
		return nil, nil, fmt.Errorf("ssr: unknown read handler %q", fn)
	}
}
