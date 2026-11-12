package traffic

import (
	"fmt"
	fhttp "github.com/bogdanfinn/fhttp"
	fhttp2 "github.com/bogdanfinn/fhttp/http2"
	futls "github.com/bogdanfinn/utls"
	"io"
	"net"
	"net/http"

	"forge/traffic/impersonate"
)

// h2WireProfile is the immutable portion of a browser's HTTP/2 fingerprint.
// Values are copied into a fresh fhttp transport for each upstream request so a
// task's persona cannot bleed into another task's connection pool.
type h2WireProfile struct {
	settings       []fhttp2.Setting
	connectionFlow uint32
	priorities     []fhttp2.Priority
	pseudoHeaders  []string
}

var h2WireProfiles = map[impersonate.Target]h2WireProfile{
	impersonate.Chrome: {
		settings: []fhttp2.Setting{
			{ID: fhttp2.SettingHeaderTableSize, Val: 65536},
			{ID: fhttp2.SettingEnablePush, Val: 0},
			{ID: fhttp2.SettingInitialWindowSize, Val: 6291456},
			{ID: fhttp2.SettingMaxHeaderListSize, Val: 262144},
		},
		connectionFlow: 15663105,
		priorities: []fhttp2.Priority{
			{StreamID: 3, PriorityParam: fhttp2.PriorityParam{Weight: 201}},
			{StreamID: 5, PriorityParam: fhttp2.PriorityParam{Weight: 101}},
			{StreamID: 7, PriorityParam: fhttp2.PriorityParam{Weight: 1}},
			{StreamID: 9, PriorityParam: fhttp2.PriorityParam{StreamDep: 7, Weight: 1}},
			{StreamID: 11, PriorityParam: fhttp2.PriorityParam{StreamDep: 3, Weight: 1}},
		},
		pseudoHeaders: []string{":method", ":authority", ":scheme", ":path"},
	},
	impersonate.Firefox: {
		settings: []fhttp2.Setting{
			{ID: fhttp2.SettingHeaderTableSize, Val: 65536},
			{ID: fhttp2.SettingInitialWindowSize, Val: 131072},
			{ID: fhttp2.SettingMaxFrameSize, Val: 16384},
		},
		connectionFlow: 12517377,
		pseudoHeaders:  []string{":method", ":path", ":authority", ":scheme"},
	},
	impersonate.Safari: {
		settings: []fhttp2.Setting{
			{ID: fhttp2.SettingEnablePush, Val: 0},
			{ID: fhttp2.SettingMaxConcurrentStreams, Val: 100},
			{ID: fhttp2.SettingInitialWindowSize, Val: 2097152},
			{ID: fhttp2.SettingMaxHeaderListSize, Val: 262144},
		},
		connectionFlow: 10485760,
		pseudoHeaders:  []string{":method", ":scheme", ":path", ":authority"},
	},
}

func h2Profile(target impersonate.Target) (h2WireProfile, error) {
	p, ok := h2WireProfiles[target]
	if !ok {
		return h2WireProfile{}, fmt.Errorf("%w: %q", impersonate.ErrUnknownTarget, target)
	}
	return p, nil
}

// impersonatingTransport keeps goproxy's net/http seam while fhttp owns the
// HTTP/2 client state. HTTP targets stay on net/http because there is no TLS or
// ALPN fingerprint to impersonate there.
type impersonatingTransport struct {
	t     *Traffic
	http1 *http.Transport
}

func newImpersonatingTransport(t *Traffic) *impersonatingTransport {
	return &impersonatingTransport{t: t, http1: &http.Transport{
		Proxy:                 nil,
		MaxIdleConns:          100,
		TLSHandshakeTimeout:   15_000_000_000,
		ExpectContinueTimeout: 1_000_000_000,
		DialContext:           t.egressDialContext,
	}}
}

func (t *impersonatingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Scheme != "https" {
		return t.http1.RoundTrip(req)
	}
	profile, err := h2Profile(t.t.impersonateTargetForHost(req.URL.Host))
	if err != nil {
		return nil, err
	}
	return t.roundTripH2(req, profile)
}

func (t *impersonatingTransport) roundTripH2(req *http.Request, profile h2WireProfile) (*http.Response, error) {
	fr, err := fhttp.NewRequestWithContext(req.Context(), req.Method, req.URL.String(), req.Body)
	if err != nil {
		closeRequestBody(req)
		return nil, err
	}
	fr.Host = req.Host
	fr.ContentLength = req.ContentLength
	fr.Header = make(fhttp.Header, len(req.Header)+1)
	for k, values := range req.Header {
		fr.Header[k] = append([]string(nil), values...)
	}
	fr.Header[fhttp.PHeaderOrderKey] = append([]string(nil), profile.pseudoHeaders...)
	if req.Trailer != nil {
		fr.Trailer = make(fhttp.Header, len(req.Trailer))
		for k, values := range req.Trailer {
			fr.Trailer[k] = append([]string(nil), values...)
		}
	}

	h2 := &fhttp2.Transport{
		ConnectionFlow:    profile.connectionFlow,
		Priorities:        append([]fhttp2.Priority(nil), profile.priorities...),
		PseudoHeaderOrder: append([]string(nil), profile.pseudoHeaders...),
		Settings:          make(map[fhttp2.SettingID]uint32, len(profile.settings)),
		SettingsOrder:     make([]fhttp2.SettingID, 0, len(profile.settings)),
		DialTLS: func(network, addr string, _ *futls.Config) (net.Conn, error) {
			d := &impersonate.Dialer{Target: t.t.impersonateTargetForHost(addr), InsecureSkipVerify: true, NetDial: t.t.egressDialContext}
			conn, err := d.DialTLSContext(req.Context(), network, addr)
			if err != nil {
				return nil, err
			}
			if impersonate.NegotiatedProtocol(conn) != "h2" {
				_ = conn.Close()
				return nil, fmt.Errorf("impersonate negotiated %q, want h2", impersonate.NegotiatedProtocol(conn))
			}
			return conn, nil
		},
	}
	for _, setting := range profile.settings {
		h2.Settings[setting.ID] = setting.Val
		h2.SettingsOrder = append(h2.SettingsOrder, setting.ID)
	}
	resp, err := h2.RoundTrip(fr)
	if err != nil {
		closeRequestBody(req)
		return nil, err
	}
	return &http.Response{
		Status:           resp.Status,
		StatusCode:       resp.StatusCode,
		Proto:            resp.Proto,
		ProtoMajor:       resp.ProtoMajor,
		ProtoMinor:       resp.ProtoMinor,
		Header:           http.Header(resp.Header),
		Body:             closeIdleBody{ReadCloser: resp.Body, closeIdle: h2.CloseIdleConnections},
		ContentLength:    resp.ContentLength,
		TransferEncoding: append([]string(nil), resp.TransferEncoding...),
		Close:            resp.Close,
		Uncompressed:     resp.Uncompressed,
		Trailer:          http.Header(resp.Trailer),
		Request:          req,
	}, nil
}

func (t *impersonatingTransport) CloseIdleConnections() { t.http1.CloseIdleConnections() }

type closeIdleBody struct {
	io.ReadCloser
	closeIdle func()
}

func (b closeIdleBody) Close() error {
	err := b.ReadCloser.Close()
	b.closeIdle()
	return err
}

func closeRequestBody(req *http.Request) {
	if req != nil && req.Body != nil {
		_ = req.Body.Close()
	}
}
