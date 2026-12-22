package main

// Tests for the HTTP forwarding fixes of v1.5.0 (audit findings F12, F13, F14,
// F17, F18, F20, F21, F23, F27, F28, F29, F31, F32, F33, F35). Everything runs
// against loopback targets; most of them are raw TCP servers, because net/http
// would not send the broken answers these findings are about.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------

// v150Target is a TCP server that records each request head as it was on the
// wire and answers with whatever respond writes. The connection is closed when
// respond returns.
type v150Target struct {
	URL string

	mu    sync.Mutex
	heads []string
}

func newV150Target(t *testing.T, respond func(conn net.Conn, br *bufio.Reader, head string)) *v150Target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rt := &v150Target{URL: "http://" + ln.Addr().String()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		defer wg.Wait()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				br := bufio.NewReader(conn)
				var head strings.Builder
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
					head.WriteString(line)
				}
				rt.mu.Lock()
				rt.heads = append(rt.heads, head.String())
				rt.mu.Unlock()
				respond(conn, br, head.String())
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done })
	return rt
}

// v150Answer responds with the same bytes to every request.
func v150Answer(answer string) func(net.Conn, *bufio.Reader, string) {
	return func(conn net.Conn, _ *bufio.Reader, _ string) { io.WriteString(conn, answer) }
}

// v150UntilClosed blocks until the proxy gives up on the connection.
func v150UntilClosed(conn net.Conn) { io.Copy(io.Discard, conn) }

// requestLines returns the request lines seen so far.
func (rt *v150Target) requestLines() []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	lines := make([]string, 0, len(rt.heads))
	for _, h := range rt.heads {
		line, _, _ := strings.Cut(h, "\r\n")
		lines = append(lines, line)
	}
	return lines
}

// v150Server runs all three endpoints on a real HTTP server, for tests that
// need what a client sees on the wire rather than what a recorder was told.
func v150Server(t *testing.T, cfg *config) *httptest.Server {
	t.Helper()
	client := newUpstreamClient(cfg)
	mux := http.NewServeMux()
	mux.Handle("/proxy", proxyHandler(cfg, client))
	mux.Handle("/inspect", inspectHandler(cfg, client))
	mux.Handle("/page", pageHandler(cfg, client))
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// v150Do sends one request to the endpoint through srv and returns the
// response with its body and the error of reading that body.
func v150Do(t *testing.T, srv *httptest.Server, cfg *config, method, endpoint, target, extra string) (*http.Response, []byte, error) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+endpoint+"?url="+url.QueryEscape(target)+extra, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Proxy-Token", cfg.sessionToken)
	req.Header.Set("Accept-Encoding", "gzip") // as a browser: no transparent decoding
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, endpoint, err)
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(resp.Body)
	return resp, body, readErr
}

// v150JSON decodes body into a generic map, so a test sees exactly which
// keys are there.
func v150JSON(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("decode JSON: %v — body: %q", err, body)
	}
	return m
}

func v150WantError(t *testing.T, got any, code string, status int, typ string) {
	t.Helper()
	m, _ := got.(map[string]any)
	if m == nil || m["error"] != code || m["status"] != float64(status) || m["type"] != typ || m["message"] == "" {
		t.Errorf("error object = %v, want %s/%d/%q with a message", got, code, status, typ)
	}
}

func v150Gzip(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	io.WriteString(zw, s)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// -----------------------------------------------------------------------
// F14, F28: fragment and spaces in the target URL
// -----------------------------------------------------------------------

func TestV150_FragmentNeverReachesTheTarget(t *testing.T) {
	for _, tc := range []struct{ in, wire string }{
		{"/doc#section", "/doc"},
		{"/doc?a=1#section", "/doc?a=1"},
		{"/doc#a?b=1", "/doc"},
		{"/doc%23section", "/doc%23section"}, // an escaped "#" is part of the path
	} {
		for _, endpoint := range []string{"/proxy", "/inspect", "/page"} {
			t.Run(endpoint+tc.in, func(t *testing.T) {
				target := newV150Target(t, v150Answer("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
				cfg := testCfg(t, nil)
				_, body, _ := v150Do(t, v150Server(t, cfg), cfg, http.MethodGet, endpoint, target.URL+tc.in, "")
				lines := target.requestLines()
				if len(lines) == 0 {
					t.Fatal("no request reached the target")
				}
				for _, line := range lines {
					if _, uri, _ := strings.Cut(line, " "); uri != tc.wire+" HTTP/1.1" {
						t.Errorf("request line %q, want path %s", line, tc.wire)
					}
				}
				if endpoint == "/page" {
					page := v150JSON(t, body)
					if page["url"] != target.URL+tc.wire || page["finalUrl"] != target.URL+tc.wire {
						t.Errorf("url=%v finalUrl=%v", page["url"], page["finalUrl"])
					}
				}
			})
		}
	}
	t.Run("only a fragment", func(t *testing.T) {
		rr := doProxy(t, testCfg(t, nil), http.MethodGet, "#section", "", nil)
		if rr.Code != http.StatusBadRequest || decodeProxyError(t, rr).Error != "bad_request" {
			t.Errorf("got %d %s", rr.Code, rr.Body)
		}
	})
}

func TestV150_QuerySpacesAreEscaped(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			w.Header().Set("Location", "/search?q=a b c")
			w.WriteHeader(http.StatusFound)
			return
		}
		fmt.Fprint(w, r.RequestURI)
	}))
	defer target.Close()
	const wire = "/search?q=a%20b%20c"

	for _, start := range []string{"/search?q=a b c", "/start"} {
		t.Run(start, func(t *testing.T) {
			cfg := testCfg(t, nil)
			rr := doProxy(t, cfg, http.MethodGet, target.URL+start, "&follow=1", nil)
			if rr.Code != http.StatusOK || rr.Body.String() != wire {
				t.Errorf("/proxy: %d %q", rr.Code, rr.Body)
			}
			if got := rr.Header().Get("X-Upstream-Final-URL"); got != target.URL+wire {
				t.Errorf("X-Upstream-Final-URL = %q", got)
			}
			page := decodePage(t, doPage(t, cfg, target.URL+start, ""))
			if page.Status != http.StatusOK || page.HTML != wire || page.FinalURL != target.URL+wire {
				t.Errorf("/page: status=%d html=%q finalUrl=%q", page.Status, page.HTML, page.FinalURL)
			}
			res := decodeInspect(t, doInspect(t, cfg, target.URL+start, ""))
			if start == "/start" && res.Location != target.URL+wire {
				t.Errorf("/inspect location = %q", res.Location)
			}
			if start != "/start" && res.Status != http.StatusOK {
				t.Errorf("/inspect status = %d", res.Status)
			}
		})
	}
}

// -----------------------------------------------------------------------
// F21: a status that is no final HTTP status
// -----------------------------------------------------------------------

func TestV150_InvalidUpstreamStatus(t *testing.T) {
	for _, status := range []string{"099", "000", "101"} {
		t.Run(status, func(t *testing.T) {
			logged := captureLog(t)
			target := newV150Target(t, v150Answer("HTTP/1.1 "+status+" X\r\nX-From-Target: 1\r\nContent-Length: 0\r\n\r\n"))
			cfg := testCfg(t, nil)
			srv := v150Server(t, cfg)

			resp, body, _ := v150Do(t, srv, cfg, http.MethodGet, "/proxy", target.URL+"/", "")
			if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-From-Target") != "" ||
				resp.Header.Get("Access-Control-Allow-Origin") == "" {
				t.Errorf("/proxy: %d %v", resp.StatusCode, resp.Header)
			}
			v150WantError(t, v150JSON(t, body), "upstream_error", 502, "Upstream error")

			resp, body, _ = v150Do(t, srv, cfg, http.MethodGet, "/inspect", target.URL+"/", "")
			if resp.StatusCode != http.StatusBadGateway {
				t.Errorf("/inspect: %d", resp.StatusCode)
			}
			v150WantError(t, v150JSON(t, body), "upstream_error", 502, "Upstream error")

			_, body, _ = v150Do(t, srv, cfg, http.MethodGet, "/page", target.URL+"/", "")
			v150WantError(t, v150JSON(t, body)["error"], "upstream_error", 502, "Upstream error")

			n, _ := strconv.Atoi(status)
			if !strings.Contains(logged.String(), fmt.Sprintf("invalid final status %d", n)) {
				t.Errorf("the log does not name the status: %s", logged.String())
			}
		})
	}
}

// -----------------------------------------------------------------------
// F23: a body without Content-Length is read before anything is answered
// -----------------------------------------------------------------------

func TestV150_ProxyBrokenBodyIsAnError(t *testing.T) {
	half := v150Gzip(t, strings.Repeat("golden body ", 5000))
	half = half[:len(half)/2]
	chunk := func(b []byte) string { return fmt.Sprintf("%x\r\n%s\r\n", len(b), b) }
	const head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-From-Target: 1\r\nCache-Control: max-age=60\r\n" +
		"Transfer-Encoding: chunked\r\n"

	for _, tc := range []struct {
		name, answer, code, typ string
		stall                   bool
		status                  int
	}{
		{"plain, aborted", head + "\r\n" + chunk([]byte("hello")), "upstream_error", "Upstream error", false, 502},
		{"gzip, aborted", head + "Content-Encoding: gzip\r\n\r\n" + chunk(half), "upstream_error", "Upstream error", false, 502},
		{"plain, timeout", head + "\r\n" + chunk([]byte("hello")), "timeout", "Connection timeout", true, 504},
		{"gzip, timeout", head + "Content-Encoding: gzip\r\n\r\n" + chunk(half), "timeout", "Connection timeout", true, 504},
		{"until close, timeout", "HTTP/1.1 200 OK\r\nX-From-Target: 1\r\n\r\nhello", "timeout", "Connection timeout", true, 504},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newV150Target(t, func(conn net.Conn, _ *bufio.Reader, _ string) {
				io.WriteString(conn, tc.answer)
				if tc.stall {
					v150UntilClosed(conn)
				}
			})
			cfg := testCfg(t, nil)
			if tc.stall {
				cfg.requestTimeout = 300 * time.Millisecond
			}
			resp, body, readErr := v150Do(t, v150Server(t, cfg), cfg, http.MethodGet, "/proxy", target.URL+"/", "")
			if readErr != nil || resp.StatusCode != tc.status {
				t.Fatalf("status %d, read error %v, body %q", resp.StatusCode, readErr, body)
			}
			v150WantError(t, v150JSON(t, body), tc.code, tc.status, tc.typ)
			if got := resp.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q", got)
			}
			if resp.Header.Get("Access-Control-Allow-Origin") == "" {
				t.Error("no CORS headers")
			}
			for name := range resp.Header {
				if name == "Content-Encoding" || name == "Cache-Control" || name == "X-From-Target" || strings.HasPrefix(name, "X-Upstream-") {
					t.Errorf("%s of the broken response reached the client: %q", name, resp.Header.Get(name))
				}
			}
		})
	}

	t.Run("HTTP/2, aborted", func(t *testing.T) {
		target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, "<html>partial")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}))
		target.EnableHTTP2 = true
		target.StartTLS()
		defer target.Close()
		roots := target.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		rr := doProxy(t, testCfg(t, roots), http.MethodGet, target.URL, "", nil)
		if rr.Code != http.StatusBadGateway {
			t.Fatalf("got %d %s", rr.Code, rr.Body)
		}
		v150WantError(t, v150JSON(t, rr.Body.Bytes()), "upstream_error", 502, "Upstream error")
	})

	// With a Content-Length the body is still streamed, and a short one ends
	// in a broken connection for the client, as before.
	t.Run("Content-Length, aborted", func(t *testing.T) {
		target := newV150Target(t, v150Answer("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nhello"))
		cfg := testCfg(t, nil)
		resp, body, readErr := v150Do(t, v150Server(t, cfg), cfg, http.MethodGet, "/proxy", target.URL+"/", "")
		if resp.StatusCode != http.StatusOK || !errors.Is(readErr, io.ErrUnexpectedEOF) {
			t.Errorf("status %d, body %q, read error %v", resp.StatusCode, body, readErr)
		}
	})
}

func TestV150_ProxyPlainChunked(t *testing.T) {
	const size = 5000
	full := strings.Repeat("0123456789", size/10)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.(http.Flusher).Flush()
		io.WriteString(w, full)
	}))
	defer target.Close()

	for _, tc := range []struct {
		limit     int64
		want      int
		truncated string
	}{{100, 100, "1"}, {size - 1, size - 1, "1"}, {size, size, ""}, {size + 1, size, ""}, {0, size, ""}} {
		t.Run(strconv.FormatInt(tc.limit, 10), func(t *testing.T) {
			cfg := testCfg(t, nil)
			cfg.maxResponseBytes = tc.limit
			resp, body, err := v150Do(t, v150Server(t, cfg), cfg, http.MethodGet, "/proxy", target.URL, "")
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != full[:tc.want] {
				t.Errorf("status %d, %d bytes, error %v", resp.StatusCode, len(body), err)
			}
			if got := resp.Header.Get("X-Upstream-Truncated"); got != tc.truncated {
				t.Errorf("X-Upstream-Truncated = %q, want %q", got, tc.truncated)
			}
			// The target announced no size, and the bytes may have been
			// decompressed on the way: nothing to report.
			if got, ok := resp.Header["X-Upstream-Content-Length"]; ok {
				t.Errorf("X-Upstream-Content-Length = %q", got)
			}
		})
	}
}

// -----------------------------------------------------------------------
// F31: partial bodies in JSON
// -----------------------------------------------------------------------

func TestV150_PartialBodyIsReported(t *testing.T) {
	const text = "<html>partial"
	half := v150Gzip(t, strings.Repeat("golden body ", 5000))
	half = half[:len(half)/2]
	chunked := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + fmt.Sprintf("%x\r\n%s\r\n", len(text), text)

	for _, tc := range []struct {
		name, answer, code string
		status             int
		stall, gz          bool
	}{
		{"chunked, aborted", chunked, "upstream_error", 502, false, false},
		{"chunked, timeout", chunked, "timeout", 504, true, false},
		{"Content-Length, aborted", "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n" + text, "upstream_error", 502, false, false},
		{"gzip, aborted", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 99999\r\n\r\n" + string(half), "upstream_error", 502, false, true},
		{"gzip header, aborted", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 99999\r\n\r\n" + string(half[:5]), "upstream_error", 502, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newV150Target(t, func(conn net.Conn, _ *bufio.Reader, head string) {
				if strings.HasPrefix(head, "HEAD ") {
					io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
					return
				}
				io.WriteString(conn, tc.answer)
				if tc.stall {
					v150UntilClosed(conn)
				}
			})
			cfg := testCfg(t, nil)
			if tc.stall {
				cfg.requestTimeout = 300 * time.Millisecond
			}
			for _, ep := range []struct{ name, bodyKey string }{{"/page", "html"}, {"/inspect", "body"}} {
				var rr *httptest.ResponseRecorder
				if ep.name == "/page" {
					rr = doPage(t, cfg, target.URL+"/", "")
				} else {
					rr = doInspect(t, cfg, target.URL+"/", "&body=1")
				}
				got := v150JSON(t, rr.Body.Bytes())
				if rr.Code != http.StatusOK || got["status"] != float64(200) || got["truncated"] != true {
					t.Errorf("%s: HTTP %d status=%v truncated=%v", ep.name, rr.Code, got["status"], got["truncated"])
				}
				if e, ok := got["error"]; e != nil || ok != (ep.name == "/page") {
					t.Errorf("%s: error = %v (present %v)", ep.name, e, ok)
				}
				if _, ok := got["decodeError"]; ok {
					t.Errorf("%s: a cut transfer is not a decoding error", ep.name)
				}
				typ := "Upstream error"
				if tc.code == "timeout" {
					typ = "Connection timeout"
				}
				v150WantError(t, got["bodyError"], tc.code, tc.status, typ)
				body, _ := got[ep.bodyKey].(string)
				switch {
				case tc.gz && !strings.HasPrefix(body, "golden body golden body"):
					t.Errorf("%s: decoded part missing: %.40q", ep.name, body)
				case !tc.gz && !strings.Contains(tc.answer, "gzip") && body != text:
					t.Errorf("%s: body = %q", ep.name, body)
				}
				if ep.name == "/page" && !tc.gz && !strings.Contains(tc.answer, "gzip") && got["transferSize"] != float64(len(text)) {
					t.Errorf("transferSize = %v, want the %d bytes that arrived", got["transferSize"], len(text))
				}
			}
		})
	}
}

// -----------------------------------------------------------------------
// F35: text that is not UTF-8
// -----------------------------------------------------------------------

func TestV150_InvalidUTF8IsReported(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		limit      int64
		gz, want   bool
	}{
		{"latin1", "<title>M\xfcller & S\xf6hne</title>", 1000, false, true},
		{"latin1, gzip", "<title>M\xfcller</title>", 1000, true, true},
		{"latin1, cut", "M\xfcller " + strings.Repeat("x", 100), 20, false, true},
		{"utf-8", "<title>Müller & Söhne</title>", 1000, false, false},
		{"utf-8, cut inside a character", "Müller", 2, false, false},
		{"utf-8 with U+FFFD", "a\uFFFDb", 1000, false, false},
		{"empty", "", 1000, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
				if tc.gz {
					w.Header().Set("Content-Encoding", "gzip")
					w.Write(v150Gzip(t, tc.body))
					return
				}
				io.WriteString(w, tc.body)
			}))
			defer target.Close()
			cfg := testCfg(t, nil)
			cfg.maxResponseBytes = tc.limit
			for name, rr := range map[string]*httptest.ResponseRecorder{
				"/page":    doPage(t, cfg, target.URL, ""),
				"/inspect": doInspect(t, cfg, target.URL, "&body=1"),
			} {
				v, present := v150JSON(t, rr.Body.Bytes())["invalidUtf8"]
				if present != tc.want || tc.want && v != true {
					t.Errorf("%s: invalidUtf8 = %v (present %v), want %v", name, v, present, tc.want)
				}
			}
		})
	}

	// A corrupt gzip stream may stop inside a character; that is decodeError.
	stream, found := v150Gzip(t, "ü"), false
	for cut := 11; cut < len(stream); cut++ {
		body := readDecodedBody(bytes.NewReader(stream[:cut]), "gzip", 0)
		found = found || string(body.data) == "\xc3" && body.decodeError
		if body.invalidUTF8 {
			t.Errorf("cut at %d: %q counts as invalid UTF-8", cut, body.data)
		}
	}
	if !found {
		t.Error("no cut stopped inside the character; the test proves nothing")
	}
}

// -----------------------------------------------------------------------
// F13: JSON without HTML escaping
// -----------------------------------------------------------------------

func TestV150_JSONKeepsMarkup(t *testing.T) {
	const page = `<p class="a">x &amp; y</p>`
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, page) }))
	defer target.Close()
	cfg := testCfg(t, nil)
	rr := doPage(t, cfg, target.URL, "")
	if raw := rr.Body.String(); strings.Contains(raw, `\u003c`) || strings.Contains(raw, `\u0026`) || !strings.Contains(raw, `<p class=\"a\">x &amp; y</p>`) {
		t.Errorf("markup is escaped: %s", raw)
	}
	if got := decodePage(t, rr).HTML; got != page {
		t.Errorf("html = %q", got)
	}
}

// -----------------------------------------------------------------------
// F27: a Location the URL parser rejects
// -----------------------------------------------------------------------

func TestV150_UnparseableLocation(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			target := newV150Target(t, v150Answer(fmt.Sprintf(
				"HTTP/1.1 %d X\r\nLocation: /100%%-sale\r\nX-From-Target: 1\r\nContent-Length: 2\r\n\r\nhi", status)))
			cfg := testCfg(t, nil)

			for _, extra := range []string{"", "&follow=1"} {
				rr := doProxy(t, cfg, http.MethodGet, target.URL+"/", extra, nil)
				if rr.Code != status || rr.Body.String() != "hi" || rr.Header().Get("X-From-Target") != "1" ||
					rr.Header().Get("Location") != "" || rr.Header().Get("X-Upstream-Location") != "" {
					t.Errorf("/proxy%s: %d %q %v", extra, rr.Code, rr.Body, rr.Header())
				}
			}
			res := decodeInspect(t, doInspect(t, cfg, target.URL+"/", ""))
			if res.Status != status || res.Location != "" || !slices.Equal(res.Headers["Location"], []string{"/100%-sale"}) {
				t.Errorf("/inspect: %+v", res)
			}
			page := decodePage(t, doPage(t, cfg, target.URL+"/", ""))
			if len(page.RedirectChain) != 2 || page.RedirectChain[0].Status != status ||
				page.RedirectChain[1].ErrorCategory != "bad_request" || page.Error == nil || page.Error.Error != "bad_request" {
				t.Errorf("/page: %+v %+v", page.RedirectChain, page.Error)
			}
		})
	}

	// The last Location wins, also when the first one is unusable.
	t.Run("last value counts", func(t *testing.T) {
		target := newV150Target(t, v150Answer("HTTP/1.1 302 X\r\nLocation: /100%-sale\r\nLocation: /ok\r\nContent-Length: 0\r\n\r\n"))
		if res := decodeInspect(t, doInspect(t, testCfg(t, nil), target.URL+"/", "")); res.Location != target.URL+"/ok" {
			t.Errorf("location = %q", res.Location)
		}
	})
}

// What http.Client added on top of the transport and the proxy relies on.
func TestV150_UpstreamErrorsKeepTheirShape(t *testing.T) {
	logged := captureLog(t)
	cfg := testCfg(t, nil)

	// Method and URL in the log, but no userinfo.
	dead := closedPortURL(t)
	rr := doProxy(t, cfg, http.MethodHead, strings.Replace(dead, "http://", "http://user:geheim@", 1)+"/x", "", nil)
	if rr.Code != http.StatusBadGateway {
		t.Errorf("got %d", rr.Code)
	}
	if out := logged.String(); !strings.Contains(out, `Head "`+dead+`/x": `) || strings.Contains(out, "geheim") || strings.Contains(out, "user") {
		t.Errorf("log: %s", out)
	}

	// https:// to a plain HTTP server.
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer plain.Close()
	resp, _, _, err := doTraced(context.Background(), newUpstreamClient(cfg), http.MethodGet,
		strings.Replace(plain.URL, "http://", "https://", 1), httptest.NewRequest(http.MethodGet, "/", nil), nil)
	if err == nil {
		resp.Body.Close()
	}
	var uerr *url.Error
	if !errors.Is(err, http.ErrSchemeMismatch) || !errors.As(err, &uerr) || uerr.Op != "Get" {
		t.Errorf("err = %#v", err)
	}
	if code, _ := classifyUpstreamError(err); code != "tls_error" {
		t.Errorf("code = %q", code)
	}
}

// -----------------------------------------------------------------------
// F29: a target that never answers HEAD
// -----------------------------------------------------------------------

func TestV150_InspectBodySurvivesHangingHEAD(t *testing.T) {
	target := newV150Target(t, func(conn net.Conn, _ *bufio.Reader, head string) {
		if strings.HasPrefix(head, "HEAD ") {
			v150UntilClosed(conn)
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	})
	cfg := testCfg(t, nil)
	cfg.requestTimeout = 900 * time.Millisecond
	rr := doInspect(t, cfg, target.URL+"/", "&body=1")
	if rr.Code != http.StatusOK {
		t.Fatalf("got %d %s", rr.Code, rr.Body)
	}
	if res := decodeInspect(t, rr); res.Status != http.StatusOK || res.Body != "ok" {
		t.Errorf("%+v", res)
	}
}

// -----------------------------------------------------------------------
// F32, F33: requests and hops of /page
// -----------------------------------------------------------------------

func TestV150_PageAsksOnce(t *testing.T) {
	for _, tc := range []struct {
		name, headStatus, headEncoding, wantEncoding string
		want                                         []string
	}{
		{"HEAD", "200 OK", "br", "br", []string{"HEAD /", "GET /"}},
		{"HEAD without encoding", "200 OK", "", "gzip", []string{"HEAD /", "GET /"}},
		// The encoding of a 405 answer says nothing about the page; the
		// repeated GET (browser's Accept-Encoding) does.
		{"HEAD refused", "405 Method Not Allowed", "deflate", "zstd", []string{"HEAD /", "GET /", "GET /"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := string(v150Gzip(t, "page"))
			target := newV150Target(t, func(conn net.Conn, _ *bufio.Reader, head string) {
				enc := ""
				switch {
				case strings.HasPrefix(head, "HEAD "):
					if tc.headEncoding != "" {
						enc = "Content-Encoding: " + tc.headEncoding + "\r\n"
					}
					io.WriteString(conn, "HTTP/1.1 "+tc.headStatus+"\r\n"+enc+"\r\n")
				case strings.Contains(head, "Accept-Encoding: gzip, deflate\r\n"):
					fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
				default:
					io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: 1\r\n\r\nx")
				}
			})
			cfg := testCfg(t, nil)
			req := httptest.NewRequest(http.MethodGet, "/page?url="+url.QueryEscape(target.URL+"/"), nil)
			req.Header.Set("X-Proxy-Token", cfg.sessionToken)
			req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
			rr := httptest.NewRecorder()
			pageHandler(cfg, newUpstreamClient(cfg)).ServeHTTP(rr, req)

			page := decodePage(t, rr)
			if page.HTML != "page" || page.ContentEncoding != tc.wantEncoding ||
				!slices.Equal(page.Headers["Content-Encoding"], []string{tc.wantEncoding}) || len(page.RedirectChain) != 1 {
				t.Errorf("html=%q encoding=%q headers=%v hops=%d", page.HTML, page.ContentEncoding, page.Headers, len(page.RedirectChain))
			}
			var got []string
			for _, line := range target.requestLines() {
				got = append(got, strings.TrimSuffix(line, " HTTP/1.1"))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("requests = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestV150_PageRedirectWithoutLocationIsOneHop(t *testing.T) {
	for _, status := range []int{300, 301, 302, 304} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/start" {
					w.Header().Set("Location", "/end")
					w.WriteHeader(http.StatusFound)
					return
				}
				w.WriteHeader(status)
			}))
			defer target.Close()
			cfg := testCfg(t, nil)

			page := decodePage(t, doPage(t, cfg, target.URL+"/end", ""))
			if len(page.RedirectChain) != 1 || page.RedirectChain[0].Hop != 1 || page.RedirectChain[0].Method != http.MethodGet ||
				page.RedirectChain[0].Status != status || page.Status != status || page.Error != nil {
				t.Errorf("chain = %+v error = %+v", page.RedirectChain, page.Error)
			}
			page = decodePage(t, doPage(t, cfg, target.URL+"/start", ""))
			if len(page.RedirectChain) != 2 || page.RedirectChain[1].Hop != 2 || page.RedirectChain[1].Status != status {
				t.Errorf("after a redirect: chain = %+v", page.RedirectChain)
			}
		})
	}
}

// -----------------------------------------------------------------------
// F20: responses without a body
// -----------------------------------------------------------------------

func TestV150_BodilessResponses(t *testing.T) {
	for _, tc := range []struct {
		name, method, answer string
		status               int
		cl, xcl              string
	}{
		{"HEAD above the cap", "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n", 200, "99999999", "99999999"},
		{"HEAD gzip without length", "HEAD", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n", 200, "", ""},
		{"HEAD chunked", "HEAD", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", 200, "", ""},
		{"HEAD small", "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n", 200, "7", "7"},
		{"GET 304 gzip", "GET", "HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\n\r\n", 304, "", ""},
		{"HEAD 304 gzip", "HEAD", "HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\n\r\n", 304, "", ""},
		{"GET 204 gzip", "GET", "HTTP/1.1 204 No Content\r\nContent-Encoding: gzip\r\n\r\n", 204, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newV150Target(t, v150Answer(tc.answer))
			cfg := testCfg(t, nil)
			resp, body, err := v150Do(t, v150Server(t, cfg), cfg, tc.method, "/proxy", target.URL+"/", "")
			if err != nil || resp.StatusCode != tc.status || len(body) != 0 {
				t.Errorf("status %d body %q error %v", resp.StatusCode, body, err)
			}
			if got := resp.Header.Get("Content-Length"); got != tc.cl {
				t.Errorf("Content-Length = %q, want %q", got, tc.cl)
			}
			if got := resp.Header.Get("X-Upstream-Content-Length"); got != tc.xcl {
				t.Errorf("X-Upstream-Content-Length = %q, want %q", got, tc.xcl)
			}
			if got := resp.Header.Get("X-Upstream-Truncated"); got != "" {
				t.Errorf("X-Upstream-Truncated = %q", got)
			}
		})
	}
}

// -----------------------------------------------------------------------
// F17, F18: POST bodies
// -----------------------------------------------------------------------

func TestV150_PostKeepsContentLength(t *testing.T) {
	type seen struct {
		length int64
		te     []string
		body   string
	}
	got := make(chan seen, 1)
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{r.ContentLength, r.TransferEncoding, string(b)}
	}))
	defer target.Close()
	cfg := testCfg(t, nil)
	srv := v150Server(t, cfg)

	for _, tc := range []struct {
		name    string
		body    io.Reader
		want    string
		length  int64
		chunked bool
	}{
		{"known length", strings.NewReader("a=1&b=2"), "a=1&b=2", 7, false},
		{"empty", nil, "", 0, false},
		{"chunked client", io.MultiReader(strings.NewReader("a=1&b=2")), "a=1&b=2", -1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/proxy?url="+url.QueryEscape(target.URL), tc.body)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Proxy-Token", cfg.sessionToken)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("got %d", resp.StatusCode)
			}
			if s := <-got; s.length != tc.length || (len(s.te) > 0) != tc.chunked || s.body != tc.want {
				t.Errorf("target saw %+v", s)
			}
		})
	}
}

func TestV150_StalledUploadTimesOut(t *testing.T) {
	for _, tc := range []struct {
		name    string
		respond func(net.Conn, *bufio.Reader, string)
	}{
		{"target waits", func(conn net.Conn, br *bufio.Reader, _ string) { io.Copy(io.Discard, br) }},
		{"target answers at once", func(conn net.Conn, br *bufio.Reader, _ string) {
			io.WriteString(conn, "HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n")
			io.Copy(io.Discard, br)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newV150Target(t, tc.respond)
			cfg := testCfg(t, nil)
			cfg.requestTimeout = 200 * time.Millisecond
			srv := v150Server(t, cfg)

			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			fmt.Fprintf(conn, "POST /proxy?url=%s HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Proxy-Token: %s\r\nContent-Length: 100000\r\n\r\nhello",
				url.QueryEscape(target.URL+"/"), cfg.sessionToken)
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("no answer while the upload stalls: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusGatewayTimeout && !(tc.name != "target waits" && resp.StatusCode == 413) {
				t.Errorf("got %d %s", resp.StatusCode, body)
			}
			if resp.StatusCode == http.StatusGatewayTimeout {
				v150WantError(t, v150JSON(t, body), "timeout", 504, "Connection timeout")
			}
			// The rest of the body never came, so the connection must not
			// be used for another request.
			if _, err := br.ReadByte(); err != io.EOF {
				t.Errorf("connection stays open: %v", err)
			}
		})
	}
}

// The upload deadline belongs to one request: a later one on the same client
// connection, sent after that deadline has passed, must not notice it.
func TestV150_UploadDeadlineEndsWithTheRequest(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s", r.Method, b)
	}))
	defer target.Close()
	cfg := testCfg(t, nil)
	cfg.requestTimeout = 100 * time.Millisecond
	srv := v150Server(t, cfg)

	send := func(method, body string) (string, bool) {
		var reused bool
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused },
		})
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+"/proxy?url="+url.QueryEscape(target.URL), strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Proxy-Token", cfg.sessionToken)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d %s", resp.StatusCode, b), reused
	}
	if got, _ := send(http.MethodPost, "one"); got != "200 POST one" {
		t.Fatalf("first request: %s", got)
	}
	time.Sleep(cfg.requestTimeout + 1100*time.Millisecond)
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		got, reused := send(method, map[string]string{http.MethodPost: "two"}[method])
		if want := map[string]string{http.MethodPost: "200 POST two", http.MethodGet: "200 GET "}[method]; got != want || !reused {
			t.Errorf("%s after the deadline: %q, connection reused: %v", method, got, reused)
		}
	}
}

// -----------------------------------------------------------------------
// F12: no-store for userinfo credentials
// -----------------------------------------------------------------------

func TestV150_UserinfoResponsesAreNotStored(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "private") }))
	defer target.Close()
	cfg := testCfg(t, nil)
	withAuth := func(u string) string { return strings.Replace(u, "http://", "http://user:pw@", 1) }
	run := map[string]func(string) *httptest.ResponseRecorder{
		"/inspect": func(u string) *httptest.ResponseRecorder { return doInspect(t, cfg, u, "&body=1") },
		"/page":    func(u string) *httptest.ResponseRecorder { return doPage(t, cfg, u, "") },
	}
	dead := closedPortURL(t)
	for name, do := range run {
		for _, u := range []string{target.URL, dead} {
			if got := do(withAuth(u)).Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("%s with userinfo (%s): Cache-Control = %q", name, u, got)
			}
			if got, ok := do(u).Header()["Cache-Control"]; ok {
				t.Errorf("%s without userinfo: Cache-Control = %q", name, got)
			}
		}
	}
}

// TestV150_EmptyPostLeavesTheConnectionUsable: the read deadline of a POST must
// not reach net/http's wait for the next request, which starts at once when
// there is no body.
func TestV150_EmptyPostLeavesTheConnectionUsable(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.(http.Flusher).Flush()     // no Content-Length: the buffered branch
			w.Write(make([]byte, 8<<20)) // more than the socket buffers hold
			return
		}
		io.WriteString(w, "small")
	}))
	defer target.Close()
	cfg := testCfg(t, nil)
	cfg.requestTimeout = 1500 * time.Millisecond // enough to buffer 8 MB with -race
	cfg.maxResponseBytes = 16 << 20
	srv := v150Server(t, cfg)

	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	for i, method := range []string{http.MethodPost, http.MethodGet, http.MethodGet} {
		fmt.Fprintf(conn, "%s /proxy?url=%s HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Proxy-Token: %s\r\n", method, url.QueryEscape(target.URL), cfg.sessionToken)
		if method == http.MethodPost {
			io.WriteString(conn, "Content-Length: 0\r\n")
		}
		io.WriteString(conn, "\r\n")
		if i == 0 {
			time.Sleep(cfg.requestTimeout + uploadGrace + 300*time.Millisecond) // a slow reader keeps the handler busy
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusOK || err != nil {
			t.Errorf("request %d (%s): status %d, %d bytes, %v", i+1, method, resp.StatusCode, n, err)
		}
	}
}

// TestV150_BrokenTLSBodyIsNoHandshakeFailure: after the headers a TLS error is
// a broken transfer.
func TestV150_BrokenTLSBodyIsNoHandshakeFailure(t *testing.T) {
	alert := &url.Error{Op: "Get", URL: "https://x.test/", Err: &net.OpError{Op: "local error", Err: errors.New("tls: bad record MAC")}}
	for name, pe := range map[string]*proxyError{
		"/proxy": bodyFailure(context.Background(), alert),
		"/page":  (&cappedBody{readErr: alert}).bodyError(context.Background()),
	} {
		if pe.Error != "tls_error" || strings.Contains(pe.Message, "handshake") {
			t.Errorf("%s: %+v", name, pe)
		}
	}
}
