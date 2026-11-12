package traffic

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type capturedH2 struct {
	settings      []http2.Setting
	connectionWin uint32
	priorities    []http2.PriorityParam
	pseudoHeaders []string
}

func TestImpersonatingTransportHTTP2Golden(t *testing.T) {
	for target, want := range h2WireProfiles {
		t.Run(string(target), func(t *testing.T) {
			addr, got := newH2CaptureTarget(t)
			tr := &Traffic{}
			tr.SetImpersonateTarget(string(target))
			req, err := http.NewRequest(http.MethodGet, "https://"+addr+"/probe", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := newImpersonatingTransport(tr).RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || string(body) != "ok" {
				t.Fatalf("response body = %q, %v", body, err)
			}
			select {
			case actual := <-got:
				wantSettings := make([]http2.Setting, len(want.settings))
				for i, setting := range want.settings {
					wantSettings[i] = http2.Setting{ID: http2.SettingID(setting.ID), Val: setting.Val}
				}
				if !reflect.DeepEqual(actual.settings, wantSettings) {
					t.Fatalf("SETTINGS = %#v, want %#v", actual.settings, wantSettings)
				}
				if actual.connectionWin != want.connectionFlow {
					t.Fatalf("connection WINDOW_UPDATE = %d, want %d", actual.connectionWin, want.connectionFlow)
				}
				if !reflect.DeepEqual(actual.pseudoHeaders, want.pseudoHeaders) {
					t.Fatalf("pseudo headers = %v, want %v", actual.pseudoHeaders, want.pseudoHeaders)
				}
				wantPriorities := make([]http2.PriorityParam, len(want.priorities))
				for i, priority := range want.priorities {
					wantPriorities[i] = http2.PriorityParam{StreamDep: priority.PriorityParam.StreamDep, Exclusive: priority.PriorityParam.Exclusive, Weight: priority.PriorityParam.Weight}
				}
				if len(actual.priorities) != len(wantPriorities) || (len(wantPriorities) > 0 && !reflect.DeepEqual(actual.priorities, wantPriorities)) {
					t.Fatalf("priorities = %#v, want %#v", actual.priorities, wantPriorities)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("target did not capture HTTP/2 frames")
			}
		})
	}
}

func TestImpersonatingTransportRejectsUnknownProfile(t *testing.T) {
	tr := &Traffic{}
	tr.SetImpersonateTarget("unknown")
	req, err := http.NewRequest(http.MethodGet, "https://example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newImpersonatingTransport(tr).RoundTrip(req); err == nil {
		t.Fatal("unknown profile did not fail")
	}
}

func newH2CaptureTarget(t *testing.T) (string, <-chan capturedH2) {
	t.Helper()
	cfg := testServerTLS(t)
	cfg.NextProtos = []string{"h2"}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan capturedH2, 1)
	go func() {
		defer ln.Close()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tlsConn := conn.(*tls.Conn)
		if err := tlsConn.Handshake(); err != nil || tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
			return
		}
		reader := bufio.NewReader(tlsConn)
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(reader, preface); err != nil || string(preface) != http2.ClientPreface {
			return
		}
		fr := http2.NewFramer(tlsConn, reader)
		fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
		var captured capturedH2
		var streamID uint32
		for {
			frame, err := fr.ReadFrame()
			if err != nil {
				return
			}
			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					_ = f.ForeachSetting(func(setting http2.Setting) error {
						captured.settings = append(captured.settings, setting)
						return nil
					})
				}
			case *http2.WindowUpdateFrame:
				if f.Header().StreamID == 0 {
					captured.connectionWin = f.Increment
				}
			case *http2.PriorityFrame:
				captured.priorities = append(captured.priorities, f.PriorityParam)
			case *http2.MetaHeadersFrame:
				streamID = f.Header().StreamID
				for _, field := range f.PseudoFields() {
					captured.pseudoHeaders = append(captured.pseudoHeaders, field.Name)
				}
				out <- captured
				if err := writeH2OK(fr, streamID); err != nil {
					return
				}
				return
			}
		}
	}()
	return ln.Addr().String(), out
}

func writeH2OK(fr *http2.Framer, streamID uint32) error {
	if err := fr.WriteSettings(); err != nil {
		return err
	}
	if err := fr.WriteSettingsAck(); err != nil {
		return err
	}
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	if err := encoder.WriteField(hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
		return err
	}
	if err := encoder.WriteField(hpack.HeaderField{Name: "content-length", Value: "2"}); err != nil {
		return err
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: streamID, BlockFragment: block.Bytes(), EndHeaders: true}); err != nil {
		return err
	}
	if err := fr.WriteData(streamID, true, []byte("ok")); err != nil {
		return err
	}
	return nil
}
