package main

// Tests for the network and start-up findings of the v1.5.0 audit: SSRF
// ranges, own addresses, NAT64, response header cap, DNS failover, flags,
// banner warnings, log output, shutdown and the wiring in main. httptest and
// loopback only — no real DNS, no internet.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// -----------------------------------------------------------------------
// SSRF: IPv6 ranges, NAT64, own addresses (F37, F38, F39)
// -----------------------------------------------------------------------

// ownAddrs is an interfaceAddrs source with fixed addresses.
func ownAddrs(ips ...string) func() ([]net.Addr, error) {
	var addrs []net.Addr
	for _, s := range ips {
		ip := net.ParseIP(s)
		bits := 128
		if ip.To4() != nil {
			bits = 32
		}
		addrs = append(addrs, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits/2, bits)})
	}
	return func() ([]net.Addr, error) { return addrs, nil }
}

// ssrfVerdicts returns the block reason of the pre-check and of the dialer for
// a request that does not start at a local target ("" = let through).
func ssrfVerdicts(t *testing.T, cfg *config, host, ip string) (pre, dial string) {
	t.Helper()
	pre = cfg.blockReason(host, "80", net.ParseIP(ip), false)
	err := cfg.refineBlocked(cfg.dialControlOrDefault()("tcp", net.JoinHostPort(ip, "80"), nil))
	var be *blockedError
	switch {
	case errors.As(err, &be):
		dial = be.reason
	case err != nil:
		t.Fatalf("%s: dial control: %v", ip, err)
	}
	return pre, dial
}

func TestSSRF_IPv6SpecialRanges(t *testing.T) {
	cfg := newTestConfig()
	cfg.interfaceAddrs = ownAddrs()
	blocked := []string{
		"::", "::7f00:1", "::808:808", // IPv4-compatible
		"64:ff9b:1::a00:1", "64:ff9b:1:ffff:ffff:ffff:808:808", // local-use NAT64
		"100:0:0:1::1", "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:2::1",
		"3fff::1", "3fff:fff::1", "5f00::1", "fec0::2", "feff::1",
		"2002:808:808::1", // 6to4 stays blocked whatever it embeds
	}
	for _, ip := range blocked {
		if pre, dial := ssrfVerdicts(t, cfg, ip, ip); pre != reasonAlwaysBlocked || dial != reasonAlwaysBlocked {
			t.Errorf("%s: pre-check %q, dialer %q, want always_blocked", ip, pre, dial)
		}
	}
	// Neighbours of the new ranges and ordinary addresses stay reachable;
	// ::/96 must not catch IPv4 or IPv4-mapped addresses.
	for _, ip := range []string{
		"8.8.8.8", "::ffff:8.8.8.8", "2001:1:0::1", "2001:200::1", "2001:4860:4860::8888",
		"2001:3::1", "2600::1", "2a00:1450::1", "64:ff9c::1", "::1:0:0:1",
	} {
		if pre, dial := ssrfVerdicts(t, cfg, ip, ip); pre != "" || dial != "" {
			t.Errorf("%s: pre-check %q, dialer %q, want public", ip, pre, dial)
		}
	}
	// ::1 keeps its own, openable class although ::/96 contains it.
	if pre, dial := ssrfVerdicts(t, cfg, "::1", "::1"); pre != reasonPrivate || dial != reasonPrivate {
		t.Errorf("::1: pre-check %q, dialer %q, want private", pre, dial)
	}
	list, err := parseAllowLocal([]string{"[::1]"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg.allowLocal = list
	if v := cfg.localVerdict("::1", "80", net.ParseIP("::1")); v != verdictAllowed {
		t.Errorf("::1 with an entry: verdict %v, want allowed", v)
	}
}

// TestSSRF_NAT64 covers the loosened rule for 64:ff9b::/96: the embedded IPv4
// address decides, at both layers, and --allow-local never opens one.
func TestSSRF_NAT64(t *testing.T) {
	const own = "93.184.216.50"
	cases := []struct {
		embedded string
		blocked  bool
	}{
		{"8.8.8.8", false}, {"93.184.216.34", false}, {"172.32.0.1", false}, {"100.128.0.1", false},
		{"127.0.0.1", true}, {"127.255.255.254", true},
		{"10.0.0.1", true}, {"172.16.0.1", true}, {"172.31.255.255", true}, {"192.168.1.1", true},
		{"169.254.169.254", true}, {"100.64.0.1", true}, {"100.100.100.200", true},
		{"0.0.0.0", true}, {"192.0.0.8", true}, {"192.0.2.1", true}, {"198.18.0.1", true},
		{"198.51.100.1", true}, {"203.0.113.5", true}, {"224.0.0.1", true}, {"240.0.0.1", true}, {"255.255.255.255", true},
		{own, true},
	}
	for _, entries := range []string{
		"",
		// Would open the plain IPv4 addresses, and names on loopback.
		"127.0.0.0/16,10.0.0.0/16,172.16.0.0/16,192.168.0.0/16,100.64.0.0/16,100.100.0.0/16,wp.example",
	} {
		cfg := newTestConfig()
		cfg.interfaceAddrs = ownAddrs(own)
		if entries != "" {
			list, err := parseAllowLocal([]string{entries}, 0)
			if err != nil {
				t.Fatal(err)
			}
			cfg.allowLocal = list
		}
		for _, tc := range cases {
			ip := make(net.IP, net.IPv6len)
			copy(ip, net.ParseIP("64:ff9b::"))
			copy(ip[12:], net.ParseIP(tc.embedded).To4())
			want := ""
			if tc.blocked {
				want = reasonAlwaysBlocked
			}
			for _, host := range []string{ip.String(), "wp.example", "other.example"} {
				for _, localStart := range []bool{false, true} {
					if got := cfg.blockReason(host, "80", ip, localStart); got != want {
						t.Errorf("entries %q, %s (%s) as %s, localStart %v: pre-check %q, want %q", entries, ip, tc.embedded, host, localStart, got, want)
					}
				}
				if _, dial := ssrfVerdicts(t, cfg, host, ip.String()); dial != want {
					t.Errorf("entries %q, %s (%s): dialer %q, want %q", entries, ip, tc.embedded, dial, want)
				}
			}
		}
	}
	if _, err := parseAllowLocal([]string{"[64:ff9b::a00:1]"}, 0); err == nil {
		t.Error("an --allow-local entry for a NAT64 address was accepted")
	}
}

// TestSSRF_DNS64Site: a DNS64 resolver adds 64:ff9b::<IPv4> to an IPv4-only
// site; the pre-check must not refuse it for that.
func TestSSRF_DNS64Site(t *testing.T) {
	cfg, _ := localCfg(t, "", map[string]string{
		"v4only.example":  "93.184.216.34,64:ff9b::5db8:d822",
		"v6only.example":  "64:ff9b::5db8:d822",
		"rebound.example": "93.184.216.34,64:ff9b::a00:1",
	}, nil)
	cfg.interfaceAddrs = ownAddrs()
	for host, want := range map[string]string{"v4only.example": "", "v6only.example": "", "rebound.example": reasonAlwaysBlocked} {
		blocked, reason := cfg.precheckHost(context.Background(), host, "443", false)
		if blocked != (want != "") || reason != want {
			t.Errorf("%s: blocked %v, reason %q, want %q", host, blocked, reason, want)
		}
	}
}

func TestSSRF_OwnAddresses(t *testing.T) {
	const own4, own6, neighbour = "93.184.216.50", "2a02:8109:1::10", "2a02:8109:1::11"
	source := ownAddrs("127.0.0.1", "192.168.1.5", own4, own6)

	cfg := newTestConfig()
	cfg.interfaceAddrs = source
	for _, tc := range []struct{ host, ip, pre, dial string }{
		{"site.example", own4, reasonPrivate, reasonPrivate},
		{"site.example", own6, reasonPrivate, reasonPrivate},
		{"site.example", "::ffff:" + own4, reasonPrivate, reasonPrivate},
		{own6, own6, reasonAlwaysBlocked, reasonPrivate}, // a literal no entry can open
		{own4, own4, reasonAlwaysBlocked, reasonPrivate},
		{"site.example", neighbour, "", ""}, // only this machine, not its network
		{"site.example", "93.184.216.34", "", ""},
		{"site.example", "192.168.1.5", reasonPrivate, reasonPrivate},
	} {
		if pre, dial := ssrfVerdicts(t, cfg, tc.host, tc.ip); pre != tc.pre || dial != tc.dial {
			t.Errorf("%s on %s: pre-check %q, dialer %q, want %q, %q", tc.host, tc.ip, pre, dial, tc.pre, tc.dial)
		}
	}

	// With a list: a listed name still reaches the machine's own public
	// address when the request started there, and only then.
	list, err := parseAllowLocal([]string{"dev.example"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg.allowLocal = list
	ip := net.ParseIP(own6)
	if got := cfg.blockReason("dev.example", "443", ip, true); got != "" {
		t.Errorf("listed name, local start: %q, want allowed", got)
	}
	if got := cfg.blockReason("dev.example", "443", ip, false); got != reasonNotAllowlisted {
		t.Errorf("listed name, public start: %q, want not_allowlisted", got)
	}
	if got := cfg.blockReason("dev.example", "8080", ip, true); got != reasonNotAllowlisted {
		t.Errorf("listed name, other port: %q, want not_allowlisted", got)
	}
	if got := cfg.blockReason("other.example", "443", ip, true); got != reasonNotAllowlisted {
		t.Errorf("unlisted name: %q, want not_allowlisted", got)
	}
	// The machine's own LAN address keeps its rule: a name entry alone does
	// not open it.
	if got := cfg.blockReason("dev.example", "443", net.ParseIP("192.168.1.5"), true); got != reasonNotAllowlisted {
		t.Errorf("listed name on the own LAN address: %q, want not_allowlisted", got)
	}

	// Interfaces unreadable: public addresses stay reachable, fixed ranges
	// stay blocked.
	cfg = newTestConfig()
	cfg.interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("no netlink") }
	if pre, dial := ssrfVerdicts(t, cfg, "site.example", "93.184.216.34"); pre != "" || dial != "" {
		t.Errorf("unreadable interfaces: public address refused (%q, %q)", pre, dial)
	}
	if pre, dial := ssrfVerdicts(t, cfg, "site.example", "10.0.0.1"); pre != reasonPrivate || dial != reasonPrivate {
		t.Errorf("unreadable interfaces: 10.0.0.1 gives %q, %q, want private", pre, dial)
	}
}

// TestSSRF_OwnAddressRedirect runs the attack end to end: a target redirects
// the proxy to a public address of the machine. Nothing may be dialled there.
func TestSSRF_OwnAddressRedirect(t *testing.T) {
	const own = "2a02:8109:1::10"
	origin := httptest.NewServer(redirectTo("http://[" + own + "]:3306/"))
	defer origin.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(origin.URL, "http://"))
	start := "http://localhost:" + port + "/"

	for _, name := range []string{"pre-check", "dialer"} {
		cfg, _ := localCfg(t, "localhost:"+port, nil, nil)
		cfg.interfaceAddrs = ownAddrs(own)
		if name == "dialer" {
			// Pre-check out of the way: the dialer must refuse on its own.
			cfg.ssrfCheck = func(string) bool { return false }
		}
		rr := doProxy(t, cfg, http.MethodGet, start, "&follow=1", nil)
		if pe := decodeProxyError(t, rr); pe.Error != "blocked_target" || pe.Reason == "" {
			t.Errorf("%s, /proxy: %d %+v, want blocked_target", name, rr.Code, pe)
		}
		page := decodePage(t, doPage(t, cfg, start, ""))
		if page.Error == nil || page.Error.Error != "blocked_target" {
			t.Errorf("%s, /page: error %+v, want blocked_target", name, page.Error)
		}
	}
}

// -----------------------------------------------------------------------
// Response header cap (F40)
// -----------------------------------------------------------------------

func TestResponseHeaderCap(t *testing.T) {
	line := strings.Repeat("<", 4000)
	for _, tc := range []struct {
		name  string
		h2    bool
		lines int
		ok    bool
	}{
		{"http1 large but legal", false, 50, true},
		{"http2 large but legal", true, 50, true},
		{"http1 too large", false, 80, false},
		{"http2 too large", true, 80, false},
		{"http2 bomb", true, 2000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for i := 0; i < tc.lines; i++ {
					w.Header().Add("X-Bomb", line)
				}
			}))
			cfg := testCfg(t, nil)
			if tc.h2 {
				srv.EnableHTTP2 = true
				srv.StartTLS()
				cfg.rootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
			} else {
				srv.Start()
			}
			defer srv.Close()

			if tc.ok {
				rr := doInspect(t, cfg, srv.URL+"/", "")
				if got := decodeInspect(t, rr); rr.Code != http.StatusOK || len(got.Headers["X-Bomb"]) != tc.lines {
					t.Fatalf("status %d, %d header lines, want 200 with %d", rr.Code, len(got.Headers["X-Bomb"]), tc.lines)
				}
				return
			}
			for path, rr := range map[string]*httptest.ResponseRecorder{
				"/inspect": doInspect(t, cfg, srv.URL+"/", ""),
				"/proxy":   doProxy(t, cfg, http.MethodGet, srv.URL+"/", "", nil),
			} {
				if pe := decodeProxyError(t, rr); rr.Code != http.StatusBadGateway || pe.Error != "upstream_error" {
					t.Errorf("%s: %d %+v, want 502 upstream_error", path, rr.Code, pe)
				}
				if rr.Body.Len() > 1000 {
					t.Errorf("%s: %d bytes of JSON", path, rr.Body.Len())
				}
			}
			rr := doPage(t, cfg, srv.URL+"/", "")
			if p := decodePage(t, rr); p.Error == nil || p.Error.Error != "upstream_error" || rr.Body.Len() > 4000 {
				t.Errorf("/page: error %+v, %d bytes of JSON, want upstream_error", p.Error, rr.Body.Len())
			}
		})
	}
}

// -----------------------------------------------------------------------
// DNS servers: failover and --dns syntax (F44, F46)
// -----------------------------------------------------------------------

// dnsStub is a DNS server on one loopback port, UDP and TCP.
type dnsStub struct {
	addr     string
	udp, tcp atomic.Int32 // queries seen
	// silent drops UDP queries (and accepts TCP without answering);
	// truncate answers UDP with the TC flag, so the client asks over TCP;
	// rcode is the response code.
	silent, truncate atomic.Bool
	rcode            atomic.Int32
}

func newDNSStub(t *testing.T) *dnsStub {
	t.Helper()
	s := &dnsStub{}
	var pc net.PacketConn
	var ln net.Listener
	for i := 0; ; i++ { // the same port for both protocols
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close()
		if i == 20 {
			t.Fatal(err)
		}
	}
	s.addr = pc.LocalAddr().String()
	t.Cleanup(func() { pc.Close(); ln.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			s.udp.Add(1)
			if !s.silent.Load() {
				_, _ = pc.WriteTo(s.answer(buf[:n], s.truncate.Load()), from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			go func() {
				var size [2]byte
				if _, err := io.ReadFull(c, size[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				s.tcp.Add(1)
				if s.silent.Load() {
					return // the connection stays open
				}
				a := s.answer(q, false)
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
			}()
		}
	}()
	return s
}

// answer echoes the question; an A query gets 127.0.0.1, AAAA no record.
func (s *dnsStub) answer(q []byte, truncated bool) []byte {
	end := 12
	for q[end] != 0 {
		end += int(q[end]) + 1
	}
	end += 5 // root label, type, class
	isA := binary.BigEndian.Uint16(q[end-4:]) == 1
	rcode := byte(s.rcode.Load())
	a := append([]byte{}, q[:end]...)
	a[2], a[3] = 0x81, 0x80|rcode
	copy(a[4:12], []byte{0, 1, 0, 0, 0, 0, 0, 0})
	if truncated {
		a[2] |= 0x02
	} else if isA && rcode == 0 {
		a[7] = 1
		a = append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1)
	}
	return a
}

func lookupVia(t *testing.T, r *net.Resolver) (time.Duration, error) {
	t.Helper()
	start := time.Now()
	ips, err := r.LookupIPAddr(context.Background(), "site.example.")
	if err == nil && (len(ips) != 1 || ips[0].String() != "127.0.0.1") {
		t.Errorf("answer %v, want 127.0.0.1", ips)
	}
	return time.Since(start), err
}

func TestDNS_FailoverUDP(t *testing.T) {
	const wait = 400 * time.Millisecond
	dead, live := newDNSStub(t), newDNSStub(t)
	dead.silent.Store(true)
	r := newDNSResolver([]string{dead.addr, live.addr}, wait)

	// A and AAAA both hit the dead server; one wait, then the live one.
	took, err := lookupVia(t, r)
	if err != nil || took < wait || took > 10*wait {
		t.Fatalf("first lookup: %v after %v, want success after about %v", err, took, wait)
	}
	asked := dead.udp.Load()
	for i := 0; i < 5; i++ {
		if took, err := lookupVia(t, r); err != nil || took >= wait {
			t.Errorf("lookup %d after the failover: %v after %v, want an immediate answer", i, err, took)
		}
	}
	if n := dead.udp.Load(); n != asked {
		t.Errorf("the dead server was asked %d more times", n-asked)
	}

	// The roles change: the resolver comes back to the first server.
	dead.silent.Store(false)
	live.silent.Store(true)
	if _, err := lookupVia(t, r); err != nil {
		t.Errorf("after the second server died: %v", err)
	}
	if took, err := lookupVia(t, r); err != nil || took >= wait {
		t.Errorf("back on the first server: %v after %v", err, took)
	}
}

// TestDNS_FirstServerPreferred: without a failure nobody else is asked.
func TestDNS_FirstServerPreferred(t *testing.T) {
	first, second := newDNSStub(t), newDNSStub(t)
	r := newDNSResolver([]string{first.addr, second.addr}, dnsServerWait)
	for i := 0; i < 3; i++ {
		if _, err := lookupVia(t, r); err != nil {
			t.Fatal(err)
		}
	}
	if first.udp.Load() != 6 || second.udp.Load() != 0 {
		t.Errorf("queries: first %d, second %d, want 6 and 0", first.udp.Load(), second.udp.Load())
	}
}

// TestDNS_ThreeServersTwoDead: Go tries each query only twice per lookup, so
// one lookup may fail, but the progress is kept. A request makes two (the
// pre-check and the dial), and therefore succeeds.
func TestDNS_ThreeServersTwoDead(t *testing.T) {
	const wait = 400 * time.Millisecond
	a, b, live := newDNSStub(t), newDNSStub(t), newDNSStub(t)
	a.silent.Store(true)
	b.silent.Store(true)
	r := newDNSResolver([]string{a.addr, b.addr, live.addr}, wait)
	if _, err := lookupVia(t, r); err != nil {
		if took, err := lookupVia(t, r); err != nil || took >= wait {
			t.Errorf("second lookup: %v after %v, want an immediate answer from the third server", err, took)
		}
	}
	if live.udp.Load() == 0 {
		t.Error("the healthy third server was skipped")
	}
}

func TestDNS_ConcurrentLookupsShareOneFailover(t *testing.T) {
	const wait = 400 * time.Millisecond
	dead, live, never := newDNSStub(t), newDNSStub(t), newDNSStub(t)
	dead.silent.Store(true)
	r := newDNSResolver([]string{dead.addr, live.addr, never.addr}, wait)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		name := fmt.Sprintf("s%d.example.", i)
		wg.Go(func() {
			if _, err := r.LookupIPAddr(context.Background(), name); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		})
	}
	wg.Wait()
	if n := never.udp.Load(); n != 0 {
		t.Errorf("the healthy second server was skipped by %d queries", n)
	}
}

// TestDNS_ServerErrorMovesOn: a server that answers SERVFAIL or REFUSED is a
// failed server too; "no such name" is an answer.
func TestDNS_ServerErrorMovesOn(t *testing.T) {
	for _, rcode := range []int32{2, 5} {
		bad, good := newDNSStub(t), newDNSStub(t)
		bad.rcode.Store(rcode)
		if _, err := lookupVia(t, newDNSResolver([]string{bad.addr, good.addr}, dnsServerWait)); err != nil {
			t.Errorf("rcode %d: %v, want the second server's answer", rcode, err)
		}
	}
	nx, other := newDNSStub(t), newDNSStub(t)
	nx.rcode.Store(3)
	r := newDNSResolver([]string{nx.addr, other.addr}, dnsServerWait)
	_, _ = lookupVia(t, r)
	_, err := lookupVia(t, r)
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound || other.udp.Load() != 0 {
		t.Errorf("NXDOMAIN: %v, second server asked %d times; want not found, 0", err, other.udp.Load())
	}
}

func TestDNS_TCP(t *testing.T) {
	const wait = 400 * time.Millisecond
	t.Run("truncated answer", func(t *testing.T) {
		s := newDNSStub(t)
		s.truncate.Store(true)
		if _, err := lookupVia(t, newDNSResolver([]string{s.addr}, wait)); err != nil || s.tcp.Load() == 0 {
			t.Errorf("%v, %d TCP queries", err, s.tcp.Load())
		}
	})
	// The conn level, with the exchange Go's resolver would do.
	query := []byte{0x7f, 0xfe, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 0, 0, 1, 0, 1}
	exchange := func(f *dnsFailover) (string, error) {
		c, err := f.dial(context.Background(), "tcp", "ignored:53")
		if err != nil {
			return "", err
		}
		defer c.Close()
		if _, ok := c.(net.PacketConn); ok {
			t.Error("TCP connection looks like UDP to Go's resolver")
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write(append([]byte{0, byte(len(query))}, query...))
		// The length and the message are separate reads, as in Go's resolver.
		if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
			return "", err
		}
		_, err = io.ReadFull(c, make([]byte, len(query)))
		return c.RemoteAddr().String(), err
	}
	t.Run("silent server", func(t *testing.T) {
		dead, live := newDNSStub(t), newDNSStub(t)
		dead.silent.Store(true)
		f := &dnsFailover{servers: []string{dead.addr, live.addr}, wait: wait}
		start := time.Now()
		if _, err := exchange(f); err == nil || time.Since(start) > 10*wait {
			t.Fatalf("silent server: %v after %v, want a timeout after %v", err, time.Since(start), wait)
		}
		if at, err := exchange(f); err != nil || at != live.addr {
			t.Errorf("second query: %s, %v, want an answer from %s", at, err, live.addr)
		}
	})
	t.Run("refused connection", func(t *testing.T) {
		live := newDNSStub(t)
		closed := strings.TrimSuffix(strings.TrimPrefix(closedPortURL(t), "http://"), "/")
		f := &dnsFailover{servers: []string{closed, live.addr}, wait: wait}
		if at, err := exchange(f); err != nil || at != live.addr {
			t.Errorf("first query: %s, %v, want an answer from %s at once", at, err, live.addr)
		}
	})
	t.Run("server error", func(t *testing.T) {
		bad, live := newDNSStub(t), newDNSStub(t)
		bad.rcode.Store(2)
		f := &dnsFailover{servers: []string{bad.addr, live.addr}, wait: wait}
		if _, err := exchange(f); err != nil {
			t.Fatal(err)
		}
		if at, _ := exchange(f); at != live.addr {
			t.Errorf("after SERVFAIL over TCP: asked %s, want %s", at, live.addr)
		}
	})
	t.Run("proper answer", func(t *testing.T) {
		good, other := newDNSStub(t), newDNSStub(t)
		f := &dnsFailover{servers: []string{good.addr, other.addr}, wait: wait}
		if _, err := exchange(f); err != nil || f.cur.Load() != 0 {
			t.Errorf("%v, moved on %d servers after a proper answer", err, f.cur.Load())
		}
	})
}

// TestDNS_FailedWriteMovesOn: a local firewall refuses the packet, and Go's
// resolver never gets to a read. A closed socket fails in the same way.
func TestDNS_FailedWriteMovesOn(t *testing.T) {
	s := newDNSStub(t)
	for _, network := range []string{"udp", "tcp"} {
		f := &dnsFailover{servers: []string{s.addr, "127.0.0.1:1"}, wait: time.Second}
		c, err := f.dial(context.Background(), network, "")
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if _, err := c.Write([]byte("x")); err == nil || f.cur.Load() != 1 {
			t.Errorf("%s: write error %v, moved on %d servers, want 1", network, err, f.cur.Load())
		}
	}
}

func TestDNS_LameReferral(t *testing.T) {
	const aa, ra = 0x04, 0x80
	msg := func(b2, b3, answers, additional byte) []byte {
		return []byte{0, 1, 0x80 | b2, b3, 0, 1, 0, answers, 0, 0, 0, additional}
	}
	for name, tc := range map[string]struct {
		b    []byte
		want bool
	}{
		"empty, neither AA nor RA": {msg(0, 0, 0, 0), true},
		"authoritative, no record": {msg(aa, 0, 0, 0), false},
		"recursive, no record":     {msg(0, ra, 0, 0), false},
		"answer":                   {msg(0, 0, 1, 0), false},
		"additional record":        {msg(0, 0, 0, 1), false},
		"NXDOMAIN":                 {msg(0, 3, 0, 0), false},
		"short":                    {[]byte{0, 1, 0x80, 0}, false},
	} {
		if got := lameReferral(tc.b); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// Two servers have to fit into the 5 s of the pre-check.
func TestDNS_WaitFitsThePrecheck(t *testing.T) {
	if 2*dnsServerWait >= 5*time.Second {
		t.Errorf("dnsServerWait = %v", dnsServerWait)
	}
}

// TestSSRF_OwnAddressesInProduction: without the test hook both the pre-check
// and the dialer ask the operating system.
func TestSSRF_OwnAddressesInProduction(t *testing.T) {
	old := systemInterfaceAddrs
	defer func() { systemInterfaceAddrs = old }()
	if addrs, err := old(); err != nil || len(addrs) == 0 {
		t.Fatalf("net.InterfaceAddrs: %v, %v", addrs, err)
	}
	systemInterfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("93.184.216.34"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	if !(&config{}).isOwnAddress(net.ParseIP("93.184.216.34")) {
		t.Error("the pre-check does not know the own address")
	}
	if err := safeDialControl("tcp4", "93.184.216.34:80", nil); !errors.Is(err, errBlockedTarget) {
		t.Errorf("the dialer lets the own address through: %v", err)
	}
	if err := safeDialControl("tcp4", "93.184.216.35:80", nil); err != nil {
		t.Errorf("a neighbour is blocked: %v", err)
	}
}

// TestDNS_CancelledCallerIsNoFailure: a client that goes away during the dial
// says nothing about the server.
func TestDNS_CancelledCallerIsNoFailure(t *testing.T) {
	s := newDNSStub(t)
	f := &dnsFailover{servers: []string{s.addr, "127.0.0.1:1"}, wait: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.dial(ctx, "tcp", ""); err == nil {
		t.Fatal("dial with a cancelled context succeeded")
	}
	if n := f.cur.Load(); n != 0 {
		t.Errorf("moved on %d servers", n)
	}
	// One server keeps the resolver's own deadline.
	far := time.Now().Add(time.Hour)
	if got := (&dnsFailover{servers: []string{s.addr}, wait: time.Second}).limit(far); !got.Equal(far) {
		t.Errorf("single server: deadline shortened to %v", got)
	}
}

func TestParseDNSServers(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string // comma-separated; "" = system
		warn int
	}{
		{"system", "", 0}, {" System ", "", 0},
		{"1.1.1.1,8.8.8.8", "1.1.1.1:53,8.8.8.8:53", 0},
		{" 9.9.9.9:5353 , ,1.1.1.1", "9.9.9.9:5353,1.1.1.1:53", 0},
		{"::1", "[::1]:53", 0}, {"[::1]", "[::1]:53", 0}, {"[::1]:5353", "[::1]:5353", 0},
		{"[2606:4700:4700::1111],2620:fe::fe", "[2606:4700:4700::1111]:53,[2620:fe::fe]:53", 0},
		{"fe80::1%eth0", "[fe80::1%eth0]:53", 0}, {"[fe80::1%eth0]:53", "[fe80::1%eth0]:53", 0},
		{"[1.1.1.1]", "1.1.1.1:53", 0},
		{"dns.quad9.net,DNS.example.:5353", "dns.quad9.net:53,DNS.example.:5353", 0},
		{"localhost:5353", "localhost:5353", 0},
		{"1.1.1.1:domain", "1.1.1.1:domain", 0}, {":53", ":53", 0}, // worked before, keep working
		{"sytem", "sytem:53", 1}, {"my_dns:53,1.1.1.1", "my_dns:53,1.1.1.1:53", 1},
	} {
		servers, warnings, err := parseDNSServers(tc.raw)
		if err != nil || strings.Join(servers, ",") != tc.want || len(warnings) != tc.warn {
			t.Errorf("%q: %q, warnings %q, %v; want %q, %d warnings", tc.raw, servers, warnings, err, tc.want, tc.warn)
		}
	}
	for _, raw := range []string{
		"127.0.0.1:99999", "127.0.0.1:0", "127.0.0.1:", "127.0.0.1:dns-x", "127.0.0.1:-1", "[::1]:",
		"[[::1]]", "[::1", "::1]", "[]", "1.1.1", "1.1.1.1.1", "300.1.1.1", "8888",
		"1.1.1.1 8.8.8.8", "1.1.1.1;8.8.8.8", "https://dns.google/dns-query", "a..b", "\"1.1.1.1\"",
		"1.1.1.1,bad name",
	} {
		servers, _, err := parseDNSServers(raw)
		if err == nil {
			t.Errorf("%q accepted as %q", raw, servers)
		} else if entry := raw[strings.LastIndex(raw, ",")+1:]; !strings.Contains(err.Error(), strconv.Quote(entry)) {
			t.Errorf("%q: error %q does not name the entry", raw, err)
		}
	}
	for _, raw := range []string{"", ",", " , "} {
		if _, _, err := parseDNSServers(raw); err == nil || err.Error() != `--dns requires at least one server or "system"` {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

// -----------------------------------------------------------------------
// Flags and banner warnings (F36, F41, F42, F43)
// -----------------------------------------------------------------------

func TestValidateFlags_TimeoutUpperBound(t *testing.T) {
	base := startFlags{timeoutSec: 86400, maxMB: 50}
	if _, err := validateFlags(base); err != nil {
		t.Errorf("--timeout 86400: %v", err)
	}
	for _, n := range []int{86401, 3074457346, 9223372037} {
		base.timeoutSec = n
		if _, err := validateFlags(base); err == nil || !strings.Contains(err.Error(), "at most 86400") {
			t.Errorf("--timeout %d: %v, want an error naming the limit", n, err)
		}
	}
}

func TestValidateFlags_EmptyOriginWarns(t *testing.T) {
	for _, raw := range []string{"", ",", " , "} {
		for _, set := range []bool{true, false} {
			start, err := validateFlags(startFlags{timeoutSec: 30, rawOrigins: raw, originSet: set})
			if err != nil || len(start.origins) != 0 {
				t.Fatalf("--origin %q: %v, origins %q", raw, err, start.origins)
			}
			warned := len(start.warnings) == 1 && strings.Contains(start.warnings[0], "EVERY website")
			if warned != set || len(start.warnings) > 1 {
				t.Errorf("--origin %q, given %v: warnings %q", raw, set, start.warnings)
			}
		}
	}
}

func TestOriginProblem(t *testing.T) {
	for _, o := range []string{
		"https://www.jpkc.com", "HTTPS://WWW.jpkc.com", "http://www.example.com", "http://localhost:3000",
		"https://x.example:8443", "http://x.example:443", "https://x.example:80", "https://[::1]:8443", "http://[::1]",
		"https://xn--mller-kva.example", "https://my_host.example", "http://intranet", "null", "NULL",
		"chrome-extension://abcdefghijklmnop", "moz-extension://0a1b-2c", "tauri://localhost", "file://",
	} {
		if p := originProblem(o); p != "" {
			t.Errorf("%q: %q, want no warning", o, p)
		}
	}
	for o, hint := range map[string]string{
		"https://www.jpkc.com/":        `write "https://www.jpkc.com"`,
		"https://www.jpkc.com/tools/":  `write "https://www.jpkc.com"`,
		"https://www.jpkc.com:443/":    `write "https://www.jpkc.com"`,
		"https://x.example?y":          `write "https://x.example"`,
		"https://x.example#y":          `write "https://x.example"`,
		"https://www.jpkc.com:443":     `write "https://www.jpkc.com"`,
		"http://x.example:80":          `write "http://x.example"`,
		"https://[::1]:443":            `write "https://[::1]"`,
		"www.jpkc.com":                 "scheme is missing",
		"localhost:3000":               "scheme is missing",
		"*":                            "leave --origin out",
		"https://*.example.com":        "wildcards",
		"https://x.example:":           "port",
		"https://x.example:0":          "port",
		"https://x.example:08443":      "port",
		"https://x.example:99999":      "port",
		"https://user@x.example":       "user name",
		"https://müller.example":       "Punycode",
		"https://":                     "not a valid origin",
		"https:///x":                   "no path",
		"https://a.example b.example":  "not a valid origin",
		"\"https://www.jpkc.com\"":     "quotation marks",
		"\u201ehttps://jpkc.com\u201c": "quotation marks",
	} {
		if p := originProblem(o); !strings.Contains(p, hint) {
			t.Errorf("%q: %q, want a hint with %q", o, p, hint)
		}
	}
}

func TestRejectedOriginLog(t *testing.T) {
	buf := captureLog(t)
	rejectedOrigins.mu.Lock() // earlier tests (and -count) left entries
	rejectedOrigins.seen = nil
	rejectedOrigins.mu.Unlock()
	cfg := newTestConfig() // allows https://test.example.com only
	const evil = "https://rejected-log-test.example"
	ask := func(method, path, origin string, h http.Handler) {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Origin", origin)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	// What a browser really sends to a proxy with a mistyped --origin: /ping
	// and preflights. Each path logs, all together one line.
	proxy := proxyHandler(cfg, http.DefaultClient)
	for i := 0; i < 50; i++ {
		ask(http.MethodGet, "/ping", evil, pingHandler(cfg))
		ask(http.MethodOptions, "/proxy", evil, proxy)
		ask(http.MethodGet, "/proxy", evil, proxy)
	}
	if n := strings.Count(buf.String(), evil); n != 1 {
		t.Errorf("%d lines for a repeated origin, want 1:\n%s", n, buf.String())
	}
	ask(http.MethodOptions, "/proxy", evil+"/preflight", proxy)
	ask(http.MethodGet, "/proxy", evil+"/request", proxy)
	ask(http.MethodGet, "/ping", "https://test.example.com", pingHandler(cfg))
	ask(http.MethodGet, "/proxy", "https://test.example.com", proxy)
	log := buf.String()
	if !strings.Contains(log, "/preflight") || !strings.Contains(log, "/request") || strings.Contains(log, "test.example.com") {
		t.Errorf("log:\n%s", log)
	}

	// Escaped, shortened, and bounded in number.
	buf = captureLog(t)
	var l originLog
	l.note("https://x.example/\x1b[2J\u009b\nforged")
	l.note("https://" + strings.Repeat("a", 5000))
	for i := 0; i < 1000; i++ {
		l.note(fmt.Sprintf("https://%d.example", i))
	}
	log = buf.String()
	if strings.ContainsAny(log, "\x1b\u009b") || !strings.Contains(log, `\nforged`) {
		t.Errorf("origin not escaped: %q", log)
	}
	if n := strings.Count(log, "\n"); n != maxRejectedOrigins+1 {
		t.Errorf("%d lines, want %d and the closing one", n, maxRejectedOrigins)
	}
	if len(log) > 10000 || !strings.Contains(log, "(shortened)") {
		t.Errorf("%d bytes of log", len(log))
	}
	if len(l.seen) > maxRejectedOrigins+1 {
		t.Errorf("%d origins kept", len(l.seen))
	}
}

// -----------------------------------------------------------------------
// Log output (F19)
// -----------------------------------------------------------------------

func TestLogSanitizer(t *testing.T) {
	for in, want := range map[string]string{
		"2026/12/22 15:00:00 plain — ÄÖÜ 漢字 “q”\n": "2026/12/22 15:00:00 plain — ÄÖÜ 漢字 “q”\n",
		"no newline":                   "no newline",
		"":                             "",
		"\n":                           "\n",
		"a\nforged line\n":             `a\nforged line` + "\n",
		"a\r\tb\x1b[2J\x07\x7f\n":      `a\r\tb\x1b[2J\a\x7f` + "\n",
		"x\u009d52;c;QQ\u009c\u009b2J": `x\u009d52;c;QQ\u009c\u009b2J`,
		"\u202etxt.exe\u2066\u200b":    `\u202etxt.exe\u2066\u200b`,
		"raw \x9b2J \xff":              `raw \x9b2J \xff`,
	} {
		var out strings.Builder
		n, err := logSanitizer{&out}.Write([]byte(in))
		if n != len(in) || err != nil || out.String() != want {
			t.Errorf("%q: wrote %q (%d, %v), want %q", in, out.String(), n, err, want)
		}
	}
	if _, err := (logSanitizer{failingWriter{}}).Write([]byte("x\n")); err == nil {
		t.Error("write error swallowed")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

// -----------------------------------------------------------------------
// main: listener, wiring, client disconnect, shutdown (F49, F50)
// -----------------------------------------------------------------------

// mainProc is main() running in a subprocess (TestCompat13_MainHelper).
type mainProc struct {
	addr, token string
	cmd         *exec.Cmd
	out         *lockedBuffer // stdout and stderr
	exited      chan struct{} // closed after Wait
}

// startMainProc starts main() with args and waits for its banner. The process
// is killed when the test ends.
func startMainProc(t *testing.T, args ...string) *mainProc {
	t.Helper()
	if testing.Short() {
		t.Skip("subprocess test")
	}
	enc, _ := json.Marshal(args)
	p := &mainProc{out: &lockedBuffer{}, exited: make(chan struct{})}
	p.cmd = exec.Command(os.Args[0], "-test.run=^TestCompat13_MainHelper$", "-test.count=1")
	p.cmd.Env = append(os.Environ(), compat13MainEnv+"="+string(enc))
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.cmd.Wait(); close(p.exited) }()
	t.Cleanup(func() { _ = p.cmd.Process.Kill(); <-p.exited })

	waitFor(t, "the banner", func() bool { return strings.Contains(p.out.String(), "Press Ctrl+C to stop.") })
	banner := p.out.String()
	field := func(re string) string {
		m := regexp.MustCompile(re).FindStringSubmatch(banner)
		if m == nil {
			t.Fatalf("banner without %s:\n%s", re, banner)
		}
		return m[1]
	}
	p.addr = field(`Address\s+:\s+http://(\S+)`)
	p.token = field(`Token\s+:\s+([0-9a-f]{48})`)
	return p
}

// get sends a request with the token and returns the body.
func (p *mainProc) get(t *testing.T, path string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://"+p.addr+path, nil)
	req.Header.Set("X-Proxy-Token", p.token)
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s: %v\n%s", path, err, p.out.String())
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return string(body)
}

// waitFor polls cond for up to 20 seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no %s within 20 seconds", what)
		}
	}
}

func TestListenLocal_LoopbackOnly(t *testing.T) {
	ln, port, err := listenLocal(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a := ln.Addr().(*net.TCPAddr)
	if !a.IP.Equal(net.IPv4(127, 0, 0, 1)) || a.Port != port || port == 0 {
		t.Errorf("listening on %v, port %d; want 127.0.0.1 and the real port", a, port)
	}
	if ln2, _, err := listenLocal(port); err == nil {
		ln2.Close()
		t.Error("the same port could be opened twice")
	}
}

func TestNewLocalServer_Limits(t *testing.T) {
	s := newLocalServer(newTestConfig(), http.DefaultClient)
	if s.ReadHeaderTimeout <= 0 || s.ReadHeaderTimeout > 30*time.Second || s.IdleTimeout <= 0 {
		t.Errorf("ReadHeaderTimeout %v, IdleTimeout %v", s.ReadHeaderTimeout, s.IdleTimeout)
	}
}

// TestMain_Wiring checks in the real main() what no handler test can see: the
// bind address, that the flag values arrive, the own-port block after a random
// port, and the sanitised log.
func TestMain_Wiring(t *testing.T) {
	stub := newDNSStub(t)
	p := startMainProc(t, "--timeout", "7", "--max-mb", "3", "--dns", stub.addr+",sytem", "--origin", "")

	_, port, _ := net.SplitHostPort(p.addr)
	// 127.0.0.2 reaches a listener on 0.0.0.0 (on Linux), not one on 127.0.0.1.
	if c, err := net.DialTimeout("tcp", "127.0.0.2:"+port, time.Second); err == nil {
		c.Close()
		t.Error("the proxy also listens on 127.0.0.2")
	}
	if !strings.Contains(p.out.String(), "EVERY website") {
		t.Errorf("no warning for the empty --origin:\n%s", p.out.String())
	}

	if !strings.Contains(p.out.String(), `"sytem" is used as the host name`) {
		t.Errorf("no warning for the suspicious --dns entry:\n%s", p.out.String())
	}

	var v versionResponse
	if err := json.Unmarshal([]byte(p.get(t, "/version")), &v); err != nil {
		t.Fatal(err)
	}
	if v.Limits.TimeoutSeconds != 7 || v.Limits.MaxBytes != 3<<20 {
		t.Errorf("limits %+v, want 7 seconds and 3 MB", v.Limits)
	}

	// cfg.port must be the real port: only then is the own port always_blocked.
	if body := p.get(t, "/inspect?url="+url.QueryEscape("http://127.0.0.1:"+port+"/")); !strings.Contains(body, reasonAlwaysBlocked) {
		t.Errorf("own port: %s", body)
	}

	// --dns: the stub is asked, and its answer (127.0.0.1) is refused.
	if body := p.get(t, "/inspect?url="+url.QueryEscape("http://site.example/")); !strings.Contains(body, "blocked_target") {
		t.Errorf("name resolved by the stub: %s", body)
	}
	if stub.udp.Load() == 0 {
		t.Error("the --dns server was never asked")
	}

	// An upstream error whose text carries a C1 control from the host name.
	stub.rcode.Store(3)
	if body := p.get(t, "/inspect?url="+url.QueryEscape("http://x\u009b2J.example/")); !strings.Contains(body, "dns_error") {
		t.Errorf("unknown name: %s", body)
	}
	waitFor(t, "log line", func() bool { return strings.Contains(p.out.String(), "inspect upstream error") })
	if out := p.out.String(); strings.Contains(out, "\u009b") || !strings.Contains(out, `x\u009b2J.example`) {
		t.Errorf("log not sanitised: %q", out)
	}
}

// TestPrecheck_LookupIsBounded: the pre-check runs outside the request's own
// timeout and needs its own limit.
func TestPrecheck_LookupIsBounded(t *testing.T) {
	cfg := newTestConfig()
	cfg.requestTimeout = time.Hour
	var left time.Duration
	cfg.lookupIP = func(ctx context.Context, _ string) ([]net.IPAddr, error) {
		if d, ok := ctx.Deadline(); ok {
			left = time.Until(d)
		}
		return nil, errors.New("no answer")
	}
	if blocked, _ := cfg.precheckHost(context.Background(), "site.example", "443", false); blocked {
		t.Error("failed lookup blocks the target")
	}
	if left <= 0 || left > 5*time.Second {
		t.Errorf("lookup limited to %v, want at most 5s", left)
	}
}

// TestClientDisconnect_EndsUpstream: when the browser goes away, the request
// to the target ends too — on every endpoint, in every phase.
func TestClientDisconnect_EndsUpstream(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		hang       string // the method that hangs
		streaming  bool   // hang after the first part of the body
	}{
		{"proxy waiting", "/proxy?", http.MethodGet, false},
		{"proxy streaming", "/proxy?", http.MethodGet, true},
		{"proxy follow", "/proxy?follow=1&", http.MethodGet, false},
		{"inspect HEAD", "/inspect?", http.MethodHead, false},
		{"inspect GET", "/inspect?get=1&", http.MethodGet, false},
		{"inspect body", "/inspect?body=1&", http.MethodGet, true},
		{"page chain", "/page?", http.MethodHead, false},
		{"page final GET", "/page?", http.MethodGet, false},
		{"page body", "/page?", http.MethodGet, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reached, ended := make(chan struct{}, 1), make(chan struct{}, 1)
			release := make(chan struct{})
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != tc.hang {
					return
				}
				if tc.streaming {
					_, _ = w.Write(bytes.Repeat([]byte("x"), 64<<10))
					w.(http.Flusher).Flush()
				}
				reached <- struct{}{}
				select {
				case <-r.Context().Done():
					ended <- struct{}{}
				case <-release:
				}
			}))
			defer target.Close()
			defer close(release)

			cfg := testCfg(t, nil)
			cfg.requestTimeout = time.Minute // never the reason it ends
			srv := newLocalServer(cfg, newUpstreamClient(cfg))
			front := httptest.NewServer(srv.Handler)
			defer front.Close()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+tc.path+"url="+url.QueryEscape(target.URL+"/"), nil)
			req.Header.Set("X-Proxy-Token", cfg.sessionToken)
			go func() {
				if res, err := http.DefaultClient.Do(req); err == nil {
					_, _ = io.Copy(io.Discard, res.Body)
					res.Body.Close()
				}
			}()
			select {
			case <-reached:
			case <-time.After(20 * time.Second):
				t.Fatal("the request never reached the target")
			}
			cancel()
			select {
			case <-ended:
			case <-time.After(10 * time.Second):
				t.Error("the upstream request runs on after the client went away")
			}
		})
	}
}

// startServe runs serveUntilSignal for handler and returns the address, the
// signal channel and the channel with its result.
func startServe(t *testing.T, handler http.Handler, limit time.Duration) (addr string, quit chan os.Signal, done chan error) {
	t.Helper()
	ln, _, err := listenLocal(0)
	if err != nil {
		t.Fatal(err)
	}
	quit, done = make(chan os.Signal, 1), make(chan error, 1)
	server := &http.Server{Handler: handler}
	t.Cleanup(func() { server.Close() })
	go func() { done <- serveUntilSignal(server, ln, quit, limit) }()
	return ln.Addr().String(), quit, done
}

func TestServe_ShutdownCancelsRequests(t *testing.T) {
	reached := make(chan struct{})
	addr, quit, done := startServe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(reached)
		<-r.Context().Done()
	}), time.Minute)
	go func() {
		if res, err := http.Get("http://" + addr); err == nil {
			res.Body.Close()
		}
	}()
	<-reached
	quit <- os.Interrupt
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown waits for the running request")
	}
}

// TestServe_ShutdownClosesOpenConnections: a connection without a request (a
// browser's preconnect) and a handler that ignores the context hold the
// shutdown up for limit only, and are closed then.
func TestServe_ShutdownClosesOpenConnections(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	addr, quit, done := startServe(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}), 100*time.Millisecond)
	idle, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	busy, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	_, _ = busy.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"))
	time.Sleep(50 * time.Millisecond) // both accepted
	quit <- os.Interrupt
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(4 * time.Second): // net/http itself would need 5
		t.Fatal("shutdown waits for the open connections")
	}
	for name, c := range map[string]net.Conn{"idle": idle, "busy": busy} {
		_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
		var ne net.Error
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("%s connection still open after the shutdown (%v)", name, err)
		}
	}
}

func TestServe_ErrorIsReturned(t *testing.T) {
	ln, _, err := listenLocal(0)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	if err := serveUntilSignal(&http.Server{}, ln, make(chan os.Signal, 1), time.Second); err == nil {
		t.Error("serving on a closed listener returned no error")
	}
}

// TestMain_Interrupt sends real signals to main().
func TestMain_Interrupt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no os.Interrupt for another process on Windows")
	}
	exits := func(p *mainProc) {
		t.Helper()
		select {
		case <-p.exited:
		case <-time.After(20 * time.Second):
			t.Fatalf("still running:\n%s", p.out.String())
		}
	}

	t.Run("one signal", func(t *testing.T) {
		for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
			p := startMainProc(t)
			_ = p.cmd.Process.Signal(sig)
			exits(p)
			if code := p.cmd.ProcessState.ExitCode(); code != 0 || !strings.Contains(p.out.String(), "Bye.") {
				t.Errorf("%v: exit code %d:\n%s", sig, code, p.out.String())
			}
		}
	})
	t.Run("second signal kills", func(t *testing.T) {
		p := startMainProc(t)
		// Holds the shutdown up for shutdownLimit.
		c, err := net.Dial("tcp", p.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		p.get(t, "/ping") // served after c was accepted
		// SIGTERM, not SIGINT: a shell starts background jobs with SIGINT
		// ignored, the tests inherit that, and so would main() here once it
		// stops handling signals. The code path is the same for both.
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		waitFor(t, "shutdown message", func() bool { return strings.Contains(p.out.String(), "Shutting down") })
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		exits(p)
		if code := p.cmd.ProcessState.ExitCode(); code == 0 || strings.Contains(p.out.String(), "Bye.") {
			t.Errorf("exit code %d, want the process killed by the second signal:\n%s", code, p.out.String())
		}
	})
}

// -----------------------------------------------------------------------
// Token file path on Windows (F55)
// -----------------------------------------------------------------------

func TestUnderWindowsFolder(t *testing.T) {
	const local, home = `C:\Users\Jean Pierre\AppData\Local`, `C:\Users\Jean Pierre`
	for path, want := range map[string]bool{
		local + `\localproxy\token`:              true,
		`c:\users\jean pierre\appdata\local\t`:   true,
		home + `\token`:                          true,
		`C:\Users\Public\token`:                  false,
		`C:\Users\Jean Pierre2\token`:            false, // prefix without separator
		`D:\Users\Jean Pierre\token`:             false,
		home:                                     false, // the folder itself
		home + `\`:                               false,
		`C:\token`:                               false,
		`\\server\share\Users\Jean Pierre\token`: false,
		``:                                       false,
	} {
		if got := underWindowsFolder(path, local, home); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
	if !underWindowsFolder(`C:\token`, `C:\`) {
		t.Error("a base with a trailing backslash is not recognised")
	}
	if underWindowsFolder(`\token`, "", "") || underWindowsFolder(`C:\x`) {
		t.Error("an unset variable counts as a folder")
	}
}
