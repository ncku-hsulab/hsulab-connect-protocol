//go:build js && wasm

// Command webterm is the browser web terminal client (PROTOCOL.md 12.8), built for GOOS=js GOARCH=wasm.
// Loading it sets globalThis.hsulabWebterm = {version, open(config)}; open returns a handle
// {write(Uint8Array), resize(cols, rows), close()} at once and connects in the background. See README.md
// for the config fields and callbacks.
package main

import (
	"syscall/js"

	"github.com/ncku-hsulab/hsulab-connect-protocol/cmd/webterm/internal/core"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// noop replaces a handle's methods once its session has ended, so a late call is harmless. It is never
// released.
var noop = js.FuncOf(func(js.Value, []js.Value) any { return nil })

func main() {
	api := js.Global().Get("Object").New()
	api.Set("version", version)
	api.Set("open", js.FuncOf(func(_ js.Value, args []js.Value) any {
		return open(arg(args, 0))
	}))
	js.Global().Set("hsulabWebterm", api)
	select {}
}

// open starts a session and returns its handle. It never blocks and never throws: a bad config ends the
// session with "invalid_config" through onState.
func open(config js.Value) js.Value {
	handle := js.Global().Get("Object").New()
	for _, m := range []string{"write", "resize", "close"} {
		handle.Set(m, noop)
	}
	if config.Type() != js.TypeObject {
		return handle
	}
	cb := newJSCallbacks(config)
	cfg, ok := readConfig(config)
	if !ok || !cb.valid() {
		if cb.onState.Type() == js.TypeFunction {
			go func() {
				cb.OnState(core.StateConnecting, "")
				cb.OnState(core.StateClosed, core.ReasonInvalidConfig)
			}()
		}
		return handle
	}
	s := core.Start(cfg, cb, dialWS)

	write := js.FuncOf(func(_ js.Value, args []js.Value) any {
		v := arg(args, 0)
		if v.Type() == js.TypeString {
			s.Write([]byte(v.String()))
		} else if p, err := fromJSBytes(v); err == nil {
			s.Write(p)
		}
		return nil
	})
	resize := js.FuncOf(func(_ js.Value, args []js.Value) any {
		s.Resize(intField(arg(args, 0)), intField(arg(args, 1)))
		return nil
	})
	closeFn := js.FuncOf(func(js.Value, []js.Value) any {
		s.Close()
		return nil
	})
	handle.Set("write", write)
	handle.Set("resize", resize)
	handle.Set("close", closeFn)
	go func() {
		<-s.Done()
		for _, m := range []string{"write", "resize", "close"} {
			handle.Set(m, noop)
		}
		write.Release()
		resize.Release()
		closeFn.Release()
	}()
	return handle
}

// readConfig reads the config fields. ok is false when trustAnchors or memberKeys is present but is not an array of
// the right elements within its bound; the session then ends with invalid_config.
func readConfig(v js.Value) (cfg core.Config, ok bool) {
	str := func(name string) string { return strField(v, name) }
	anchors, anchorsOK := readArray(v.Get("trustAnchors"), core.MaxTrustAnchors, js.TypeString, js.Value.String)
	memberKeys, keysOK := readArray(v.Get("memberKeys"), core.MaxMemberKeys, js.TypeObject, readJWK)
	if !anchorsOK || !keysOK {
		return core.Config{}, false
	}
	return core.Config{
		RelayURL:         str("relayURL"),
		UserID:           str("userId"),
		MachineID:        str("machineId"),
		GrantID:          str("grantId"),
		TerminalKeyID:    str("terminalKeyId"),
		Proof:            str("proof"),
		TargetNoiseKey:   str("targetNoiseKey"),
		MachinePublicKey: str("machinePublicKey"),
		GenesisKeyID:     str("genesisKeyId"),
		Genesis:          str("genesis"),
		TrustAnchors:     anchors,
		RPID:             str("rpId"),
		MemberKeys:       memberKeys,
		HostKeys:         str("hostKeys"),
		SSHUser:          str("sshUser"),
		SSHCertificate:   str("sshCertificate"),
		SSHPublicKey:     str("sshPublicKey"),
		NoisePublicKey:   str("noisePublicKey"),
		Cols:             intField(v.Get("cols")),
		Rows:             intField(v.Get("rows")),
		Term:             str("term"),
	}, true
}

// strField reads a string field; anything else is "", which the config check refuses where the field is required.
func strField(v js.Value, name string) string {
	f := v.Get(name)
	if f.Type() != js.TypeString {
		return ""
	}
	return f.String()
}

func readJWK(v js.Value) core.JWK {
	return core.JWK{KTY: strField(v, "kty"), CRV: strField(v, "crv"), X: strField(v, "x"), KID: strField(v, "kid")}
}

// readArray reads an array of at most limit elements of the JavaScript type want. Undefined or null is no elements;
// any other value that is not an array, or an element of another type, is refused (ok false). The config parse checks
// what the elements say.
func readArray[T any](a js.Value, limit int, want js.Type, read func(js.Value) T) (list []T, ok bool) {
	if a.Type() == js.TypeUndefined || a.Type() == js.TypeNull {
		return nil, true
	}
	if !js.Global().Get("Array").Call("isArray", a).Bool() {
		return nil, false
	}
	n := a.Get("length").Int()
	if n > limit {
		return nil, false
	}
	list = make([]T, 0, n)
	for i := range n {
		e := a.Index(i)
		if e.Type() != want {
			return nil, false
		}
		list = append(list, read(e))
	}
	return list, true
}

// intField reads a JS number; undefined is 0 (the default) and anything else that is not a whole number
// is -1, which the config check refuses.
func intField(v js.Value) int {
	switch v.Type() {
	case js.TypeUndefined, js.TypeNull:
		return 0
	case js.TypeNumber:
		f := v.Float()
		if f != float64(int(f)) {
			return -1
		}
		return int(f)
	default:
		return -1
	}
}
