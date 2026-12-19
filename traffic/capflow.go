package traffic

import (
	"net/http"
	"net/url"
)

// capFlow is the library-agnostic view of one captured HTTP exchange. The
// recording layer (record, maybePassthrough, requestHeaderLines) depends only on
// this, so the underlying MITM proxy library can be swapped without touching the
// SQLite index, blob store, full-text index, or their tests. The current source
// is go-mitmproxy; a uTLS-capable library (goproxy) is the planned replacement.
type capFlow struct {
	// Method, URL, Proto, ReqHeader, ReqBody describe the request. HostOverride
	// carries net/http's Request.Host (the real Host header, which net/http keeps
	// off Header) so the raw capture stays replayable.
	Method       string
	URL          *url.URL
	Proto        string
	ReqHeader    http.Header
	ReqBody      []byte
	HostOverride string

	// Status, RespHeader, RespBody describe the response. Nil RespHeader/zero
	// Status means request-only (e.g. an errored flow passed to maybePassthrough).
	Status     int
	RespHeader http.Header
	RespBody   []byte
	// RespTruncated records an internal replay response cap. Regular captures
	// retain their existing full-body behavior.
	RespTruncated bool
}

// reqHost returns the Host to record: the explicit net/http Host when present,
// otherwise the URL host.
func (f *capFlow) reqHost() string {
	if f.HostOverride != "" {
		return f.HostOverride
	}
	if f.URL != nil {
		return f.URL.Host
	}
	return ""
}
