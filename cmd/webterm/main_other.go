//go:build !(js && wasm)

// Command webterm is the browser web terminal client (PROTOCOL.md 12.8). It runs only as WebAssembly:
// build it with GOOS=js GOARCH=wasm (mise run webterm). The logic lives in internal/core and is tested on
// the host.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "webterm runs in a browser: build it with GOOS=js GOARCH=wasm (mise run webterm)")
	os.Exit(2)
}
