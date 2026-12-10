package transport

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptrace"
	"time"
)

type (
	wsTraceKey struct{}
	wsObserver = func(stage string, elapsed time.Duration, detail string, httpStatus int, err error)
)

// WebSocketProbeContext applies the client's WebSocket attempt budget and observes the stages of a forced
// WebSocket dial. Use the returned context for the dial and any follow-up probe. The observer may run on
// the HTTP transport's goroutines. A negative elapsed marks a stage's start. The "proxy" event reports
// the selected proxy host (empty for direct), "tls" reports the issuer CN in detail, and "ws_upgrade"
// reports the HTTP status, if received. DNS is reported only when the socket required a local lookup.
func (c *Client) WebSocketProbeContext(ctx context.Context, observe wsObserver) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithValue(ctx, wsTraceKey{}, observe), c.budget(KindWSTunnel))
}

func wsObserve(ctx context.Context, stage string, elapsed time.Duration, detail string, status int, err error) {
	if observe, ok := ctx.Value(wsTraceKey{}).(wsObserver); ok && observe != nil {
		observe(stage, elapsed, detail, status, err)
	}
}

func wsStage(ctx context.Context, stage string) func(string, int, error) {
	start := time.Now()
	wsObserve(ctx, stage, -1, "", 0, nil)
	return func(detail string, status int, err error) {
		wsObserve(ctx, stage, time.Since(start), detail, status, err)
	}
}

func wsDNSTrace(ctx context.Context) context.Context {
	if ctx.Value(wsTraceKey{}) == nil {
		return ctx
	}
	var finish func(string, int, error)
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { finish = wsStage(ctx, "dns") },
		DNSDone:  func(info httptrace.DNSDoneInfo) { finish("", 0, info.Err) },
	})
}

func wsIssuer(state tls.ConnectionState) string {
	if len(state.PeerCertificates) != 0 {
		return state.PeerCertificates[0].Issuer.CommonName
	}
	return ""
}

func wsHTTPStatus(resp *http.Response) int {
	if resp != nil {
		return resp.StatusCode
	}
	return 0
}
