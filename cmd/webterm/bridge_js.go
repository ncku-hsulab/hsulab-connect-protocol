//go:build js && wasm

package main

import (
	"errors"
	"fmt"
	"syscall/js"
	"time"
)

// Helpers between Go and JS values: bytes, promises and guarded calls.

var (
	uint8Array  = js.Global().Get("Uint8Array")
	arrayBuffer = js.Global().Get("ArrayBuffer")
)

// toJSBytes copies p into a new Uint8Array.
func toJSBytes(p []byte) js.Value {
	a := uint8Array.New(len(p))
	js.CopyBytesToJS(a, p)
	return a
}

// fromJSBytes copies a Uint8Array or an ArrayBuffer (what WebCrypto returns) into Go.
func fromJSBytes(v js.Value) ([]byte, error) {
	switch {
	case v.InstanceOf(uint8Array):
	case v.InstanceOf(arrayBuffer):
		v = uint8Array.New(v)
	default:
		return nil, errors.New("expected a Uint8Array or ArrayBuffer")
	}
	p := make([]byte, v.Get("length").Int())
	js.CopyBytesToGo(p, v)
	return p, nil
}

// call invokes fn and turns a thrown JS exception into an error.
func call(fn js.Value, args ...any) (result js.Value, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("JS callback threw: %v", r)
		}
	}()
	return fn.Invoke(args...), nil
}

// await waits for v when it is a thenable and returns its value as bytes; a plain value is used as is. It
// blocks the calling goroutine, so it must never run in a JS event callback (a js.Func).
func await(v js.Value) ([]byte, error) {
	if v.Type() != js.TypeObject || v.Get("then").Type() != js.TypeFunction {
		return fromJSBytes(v)
	}
	type settled struct {
		value js.Value
		err   error
	}
	ch := make(chan settled, 1)
	onResolve := js.FuncOf(func(_ js.Value, args []js.Value) any {
		ch <- settled{value: arg(args, 0)}
		return nil
	})
	onReject := js.FuncOf(func(_ js.Value, args []js.Value) any {
		ch <- settled{err: fmt.Errorf("promise rejected: %s", describe(arg(args, 0)))}
		return nil
	})
	defer onResolve.Release()
	defer onReject.Release()
	if _, err := call(v.Get("then").Call("bind", v), onResolve, onReject); err != nil {
		return nil, err
	}
	res := <-ch
	if res.err != nil {
		return nil, res.err
	}
	return fromJSBytes(res.value)
}

func arg(args []js.Value, i int) js.Value {
	if i < len(args) {
		return args[i]
	}
	return js.Undefined()
}

// describe renders a rejection reason without trusting its shape.
func describe(v js.Value) string {
	if v.Type() == js.TypeObject && v.Get("name").Type() == js.TypeString {
		return v.Get("name").String()
	}
	if v.Type() == js.TypeString {
		return v.String()
	}
	return v.Type().String()
}

// jsCallbacks implements core.Callbacks with the functions in the open() config.
type jsCallbacks struct {
	signHello, noiseDH, sshSign js.Value
	onData, onState, onLatency  js.Value
}

func newJSCallbacks(config js.Value) jsCallbacks {
	return jsCallbacks{
		signHello: config.Get("signHello"),
		noiseDH:   config.Get("noiseDH"),
		sshSign:   config.Get("sshSign"),
		onData:    config.Get("onData"),
		onState:   config.Get("onState"),
		onLatency: config.Get("onLatency"),
	}
}

// valid reports whether the required callbacks are functions.
func (c jsCallbacks) valid() bool {
	for _, fn := range []js.Value{c.signHello, c.noiseDH, c.sshSign, c.onData, c.onState} {
		if fn.Type() != js.TypeFunction {
			return false
		}
	}
	return true
}

func (c jsCallbacks) asyncBytes(fn js.Value, p []byte) ([]byte, error) {
	v, err := call(fn, toJSBytes(p))
	if err != nil {
		return nil, err
	}
	return await(v)
}

func (c jsCallbacks) SignHello(message []byte) ([]byte, error) {
	return c.asyncBytes(c.signHello, message)
}

func (c jsCallbacks) NoiseDH(peerPublic []byte) ([]byte, error) {
	return c.asyncBytes(c.noiseDH, peerPublic)
}

func (c jsCallbacks) SSHSign(data []byte) ([]byte, error) {
	return c.asyncBytes(c.sshSign, data)
}

// The events ignore exceptions thrown by the page: a broken listener must not stop the session.

func (c jsCallbacks) OnData(p []byte) { _, _ = call(c.onData, toJSBytes(p)) }

func (c jsCallbacks) OnState(state, detail string) {
	if detail == "" {
		_, _ = call(c.onState, state)
		return
	}
	_, _ = call(c.onState, state, detail)
}

func (c jsCallbacks) OnLatency(d time.Duration) {
	if c.onLatency.Type() == js.TypeFunction {
		_, _ = call(c.onLatency, float64(d.Microseconds())/1000)
	}
}
