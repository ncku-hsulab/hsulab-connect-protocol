//go:build js && wasm

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"syscall/js"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/cmd/webterm/internal/core"
)

// wsConn is the browser WebSocket as a byte stream of binary messages. It is written against the DOM API
// directly rather than github.com/coder/websocket, whose js build does not expose the close code and
// reason, which carry the relay's refusal codes.
type wsConn struct {
	ws js.Value

	mu      sync.Mutex
	queue   [][]byte
	cur     []byte
	status  core.CloseStatus
	local   bool // Close was called
	readyCh chan struct{}
	closed  chan struct{}
	opened  chan struct{}

	onOpen, onMessage, onClose js.Func
}

// writeHighWater pauses writes while the browser has this many bytes queued on the socket.
const writeHighWater = 1 << 20

var errClosed = errors.New("websocket closed")

// dialWS opens a WebSocket to url and waits until it is open, closed, or ctx ends.
func dialWS(ctx context.Context, url string) (core.Transport, error) {
	ws, err := newWebSocket(url)
	if err != nil {
		return nil, err
	}
	c := &wsConn{
		ws: ws, readyCh: make(chan struct{}, 1), closed: make(chan struct{}), opened: make(chan struct{}),
	}
	ws.Set("binaryType", "arraybuffer")
	c.onOpen = js.FuncOf(func(js.Value, []js.Value) any {
		close(c.opened)
		return nil
	})
	c.onMessage = js.FuncOf(func(_ js.Value, args []js.Value) any {
		c.message(arg(args, 0).Get("data"))
		return nil
	})
	c.onClose = js.FuncOf(func(_ js.Value, args []js.Value) any {
		e := arg(args, 0)
		c.closeEvent(e.Get("code").Int(), e.Get("reason").String())
		return nil
	})
	ws.Set("onopen", c.onOpen)
	ws.Set("onmessage", c.onMessage)
	ws.Set("onclose", c.onClose)

	select {
	case <-c.opened:
		return c, nil
	case <-c.closed:
		return nil, errors.New("websocket did not open")
	case <-ctx.Done():
		_ = c.Close()
		return nil, ctx.Err()
	}
}

func newWebSocket(url string) (ws js.Value, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("websocket URL refused")
		}
	}()
	return js.Global().Get("WebSocket").New(url), nil
}

func (c *wsConn) message(data js.Value) {
	if !data.InstanceOf(arrayBuffer) {
		// Text messages are not part of the protocol; end the stream.
		_ = c.Close()
		return
	}
	p, err := fromJSBytes(data)
	if err != nil || len(p) == 0 {
		return
	}
	c.mu.Lock()
	c.queue = append(c.queue, p)
	c.mu.Unlock()
	c.signal()
}

func (c *wsConn) closeEvent(code int, reason string) {
	c.mu.Lock()
	if !c.status.Known {
		c.status = core.CloseStatus{Known: true, Code: code, Reason: reason}
		close(c.closed)
	}
	c.mu.Unlock()
	c.signal()
	for _, name := range []string{"onopen", "onmessage", "onclose"} {
		c.ws.Set(name, js.Null())
	}
	c.onOpen.Release()
	c.onMessage.Release()
	c.onClose.Release()
}

func (c *wsConn) signal() {
	select {
	case c.readyCh <- struct{}{}:
	default:
	}
}

// Read returns received bytes in order. After the socket closes it drains what arrived, then returns
// io.EOF for a normal close (1000) and an error otherwise.
func (c *wsConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.cur) == 0 && len(c.queue) > 0 {
			c.cur, c.queue = c.queue[0], c.queue[1:]
		}
		if len(c.cur) > 0 {
			n := copy(p, c.cur)
			c.cur = c.cur[n:]
			c.mu.Unlock()
			return n, nil
		}
		status, local := c.status, c.local
		c.mu.Unlock()
		switch {
		case local:
			return 0, net.ErrClosed
		case status.Known && status.Code == core.CloseNormal:
			return 0, io.EOF
		case status.Known:
			return 0, errClosed
		}
		<-c.readyCh
	}
}

// Write sends p as one binary message. The browser copies the bytes; writes wait while too much is queued.
func (c *wsConn) Write(p []byte) (int, error) {
	for {
		if err := c.writable(); err != nil {
			return 0, err
		}
		if c.ws.Get("bufferedAmount").Int() < writeHighWater {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := call(c.ws.Get("send").Call("bind", c.ws), toJSBytes(p)); err != nil {
		return 0, errClosed
	}
	return len(p), nil
}

func (c *wsConn) writable() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.local || c.status.Known {
		return errClosed
	}
	return nil
}

// Close starts a normal close (1000). Reads return at once; the close event still records the status.
func (c *wsConn) Close() error {
	c.mu.Lock()
	already := c.local
	c.local = true
	c.mu.Unlock()
	c.signal()
	if !already {
		_, _ = call(c.ws.Get("close").Call("bind", c.ws), core.CloseNormal)
	}
	return nil
}

func (c *wsConn) CloseStatus() core.CloseStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}
