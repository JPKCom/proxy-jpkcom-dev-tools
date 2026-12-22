package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Tests for the TLS findings of the v1.5.0 audit. Helpers (newCert, testCfg,
// tlsServerWith, …) are in main_test.go.

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------

// abortServer accepts TCP connections, reads the first bytes the client sends
// and then drops the connection — with a FIN, or with a RST when reset is set.
// When accept is non-nil and returns true for those bytes, the connection is
// handed to srv instead of being dropped. Returns the listener's host:port.
func abortServer(t *testing.T, reset bool, accept func(first []byte) bool, srv *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 16<<10)
				n, _ := c.Read(buf)
				if accept != nil && accept(buf[:n]) {
					tc := tls.Server(&replayConn{Conn: c, head: bytes.NewReader(buf[:n])}, srv)
					_ = tc.Handshake()
					_, _ = io.Copy(io.Discard, tc)
					return
				}
				if reset {
					_ = c.(*net.TCPConn).SetLinger(0)
				}
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

// replayConn serves head before the connection's own bytes.
type replayConn struct {
	net.Conn
	head *bytes.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	if c.head.Len() > 0 {
		return c.head.Read(p)
	}
	return c.Conn.Read(p)
}

// issueText joins the issues of a report, one "type: msg" per line.
func issueText(issues []certIssue) string {
	var sb strings.Builder
	for _, i := range issues {
		sb.WriteString(i.Type + ": " + i.Msg + "\n")
	}
	return sb.String()
}

// inspectDiag runs /inspect?diag=1 and returns the decoded result, failing the
// test unless the request ended in an inline error.
func inspectDiag(t *testing.T, cfg *config, target string) inspectResponse {
	t.Helper()
	rr := doInspect(t, cfg, target, "&diag=1")
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d — %s", rr.Code, rr.Body.String())
	}
	resp := decodeInspect(t, rr)
	if resp.Error == nil {
		t.Fatalf("expected an inline error: %s", rr.Body.String())
	}
	return resp
}

// -----------------------------------------------------------------------
// F6: a hostile chain must not cost quadratic time
// -----------------------------------------------------------------------

func TestV150_ServedChainWalkIsBounded(t *testing.T) {
	// Leaf (issuer S), then n certificates all named S, each signed by the one
	// before it in the list — the walk has to try every remaining one.
	const n = 600 // what fits into crypto/tls' 256 KiB certificate message
	certs := make([]*x509.Certificate, n)
	index := map[*x509.Certificate]int{}
	for i := range certs {
		certs[i] = &x509.Certificate{RawSubject: []byte("S"), RawIssuer: []byte("S")}
		index[certs[i]] = i
	}
	certs[0].RawSubject = []byte("leaf")

	checks := 0
	signed := func(child, parent *x509.Certificate) bool {
		checks++
		c, p := index[child], index[parent]
		return (c == 0 && p == n-1) || (c > 1 && p == c-1)
	}
	if chainReachesRoot(certs, signed) {
		t.Error("no self-signed certificate in the chain, want false")
	}
	if limit := maxChainCerts * maxChainCerts; checks > limit {
		t.Errorf("%d signature checks for %d certificates, want at most %d", checks, n, limit)
	}

	// Worst case within the cap: the leaf reaches the last certificate the
	// walk may use, which again needs every other one.
	checks = 0
	chainReachesRoot(certs, func(child, parent *x509.Certificate) bool {
		checks++
		c, p := index[child], index[parent]
		return (c == 0 && p == maxChainCerts-1) || (c > 1 && p == c-1)
	})
	if limit := maxChainCerts * maxChainCerts; checks == 0 || checks > limit {
		t.Errorf("%d signature checks in the worst case, want 1 to %d", checks, limit)
	}
}

// -----------------------------------------------------------------------
// F7: signatureValid
// -----------------------------------------------------------------------

// A server certificate that carries its CA's name is self-issued, not
// self-signed: the CA's key made the signature.
func TestV150_SelfIssuedButCASigned(t *testing.T) {
	ca, caKey, caDER := newCert(t, certOpts{cn: "Same Name", isCA: true}, nil, nil)
	// A different key under the same name: testKey caches per name, so the
	// key kind keeps the two apart.
	leaf, leafKey, leafDER := newCert(t, certOpts{cn: "Same Name", key: "p384",
		ips: []net.IP{net.ParseIP("127.0.0.1")}}, ca, caKey)
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	t.Run("CA sent", func(t *testing.T) {
		srv := tlsServerWith(t, [][]byte{leafDER, caDER}, leafKey, nil, nil)
		resp := decodeInspect(t, doInspect(t, testCfg(t, pool), srv.URL, ""))
		s := resp.SSL
		if s == nil || !s.Verified {
			t.Fatalf("expected a verified connection: %+v", resp.Error)
		}
		if got := fmtBoolPtr(s.Chain[0].SignatureValid); got != "true" {
			t.Errorf("signatureValid = %s, want true (signed by the next certificate)", got)
		}
		if s.SelfSigned {
			t.Error("a CA-signed certificate must never be reported as self-signed")
		}
		if len(s.Issues) != 0 {
			t.Errorf("issues = %s", issueText(s.Issues))
		}
		if s.Chain[1].Label != "Root CA (self-signed)" {
			t.Errorf("label of the CA = %q", s.Chain[1].Label)
		}
	})

	t.Run("CA not sent", func(t *testing.T) {
		withAKI := *leaf // crypto/x509 omits the key id when both names are equal, OpenSSL writes it
		withAKI.AuthorityKeyId = ca.SubjectKeyId
		chain := buildCertificateChain([]*x509.Certificate{&withAKI}, time.Now())
		if got := fmtBoolPtr(chain[0].SignatureValid); got != "null" {
			t.Errorf("signatureValid = %s, want null: the authority key id names another key that was not sent", got)
		}
	})

	t.Run("CA-signed CA is no root", func(t *testing.T) {
		// Key rollover: the new CA key, signed by the old one, same name.
		rolled, _, _ := newCert(t, certOpts{cn: "Same Name", key: "ed25519", isCA: true}, ca, caKey)
		chain := buildCertificateChain([]*x509.Certificate{leaf, rolled, ca}, time.Now())
		if chain[1].Label != "Intermediate CA" || fmtBoolPtr(chain[1].SignatureValid) != "true" {
			t.Errorf("label %q, signatureValid %s; want an intermediate with a valid signature",
				chain[1].Label, fmtBoolPtr(chain[1].SignatureValid))
		}
		if got := fmtBoolPtr(chain[0].SignatureValid); got != "false" {
			t.Errorf("leaf signatureValid = %s, want false: the following certificate did not sign it", got)
		}
	})

	t.Run("broken self-signature stays false", func(t *testing.T) {
		broken := *ca
		broken.Signature = append([]byte(nil), ca.Signature...)
		broken.Signature[len(broken.Signature)-1] ^= 0xff
		for name, certs := range map[string][]*x509.Certificate{"alone": {&broken}, "followed": {&broken, leaf}} {
			chain := buildCertificateChain(certs, time.Now())
			if got := fmtBoolPtr(chain[0].SignatureValid); got != "false" {
				t.Errorf("%s: signatureValid = %s, want false", name, got)
			}
		}
	})
}

// "Go cannot check this algorithm" is not "the signature is wrong".
func TestV150_UnsupportedSignatureAlgorithm(t *testing.T) {
	p := newTestPKI(t)
	unknown := *p.inter
	unknown.SignatureAlgorithm = x509.UnknownSignatureAlgorithm // e.g. sha224WithRSAEncryption
	self := *p.root
	self.SignatureAlgorithm = x509.UnknownSignatureAlgorithm

	info := buildSSLInfo([]*x509.Certificate{&unknown, p.root}, nil, "", false, nil, nil, "probe", time.Now())
	if got := fmtBoolPtr(info.Chain[0].SignatureValid); got != "null" {
		t.Errorf("signatureValid = %s, want null", got)
	}
	if info.SignatureAlgorithm != "Unknown" || info.Chain[0].SignatureAlgorithm != "Unknown" {
		t.Errorf("signature algorithm = %q / %q, want Unknown", info.SignatureAlgorithm, info.Chain[0].SignatureAlgorithm)
	}
	issues := issueText(info.Issues)
	if strings.Contains(issues, "not signed by") || !strings.Contains(issues, "could not be checked") {
		t.Errorf("issues = %s", issues)
	}

	info = buildSSLInfo([]*x509.Certificate{&self}, nil, "", false, nil, nil, "probe", time.Now())
	if got := fmtBoolPtr(info.Chain[0].SignatureValid); got != "null" || info.SelfSigned {
		t.Errorf("self-issued: signatureValid = %s, selfSigned = %v", got, info.SelfSigned)
	}
}

// -----------------------------------------------------------------------
// F8, F9: contradictions and hidden faults are explained in issues
// -----------------------------------------------------------------------

func TestV150_HostMatchContradictionExplained(t *testing.T) {
	p := newTestPKI(t)
	for name, o := range map[string]certOpts{
		"CN only":       {cn: "127.0.0.1", dns: []string{}, ips: []net.IP{}},
		"IP in dNSName": {cn: "ip-as-dns.test", dns: []string{"127.0.0.1"}},
	} {
		t.Run(name, func(t *testing.T) {
			der, key := p.leaf(t, o)
			srv := tlsServerWith(t, [][]byte{der, p.interDER}, key, nil, nil)
			s := inspectDiag(t, testCfg(t, p.pool), srv.URL).SSL
			if s == nil || s.ErrorType == nil || *s.ErrorType != "Host name does not match the certificate" {
				t.Fatalf("verdict changed: %+v", s)
			}
			if s.HostMatch == nil || !*s.HostMatch {
				t.Errorf("hostMatch = %s, want true as before", fmtBoolPtr(s.HostMatch))
			}
			if issues := issueText(s.Issues); !strings.Contains(issues, "error: ") || !strings.Contains(issues, "subjectAltName") {
				t.Errorf("issues do not explain the contradiction: %q", issues)
			}
		})
	}

	t.Run("plain mismatch gets no extra issue", func(t *testing.T) {
		der, key := p.leaf(t, certOpts{cn: "other.test", dns: []string{"other.test"}})
		srv := tlsServerWith(t, [][]byte{der, p.interDER}, key, nil, nil)
		s := inspectDiag(t, testCfg(t, p.pool), srv.URL).SSL
		if len(s.Issues) != 1 || strings.Contains(issueText(s.Issues), "subjectAltName") {
			t.Errorf("issues = %s", issueText(s.Issues))
		}
	})
}

func TestV150_HiddenDistrustIsReported(t *testing.T) {
	p := newTestPKI(t)
	now := time.Now()
	day := 24 * time.Hour
	const marker = "also not trusted"
	untrusted := x509.NewCertPool()

	for _, tc := range []struct {
		name     string
		o        certOpts
		chain    func(leaf []byte) [][]byte
		roots    *x509.CertPool
		wantType string
		want     string // text of the extra issue, "" for none
	}{
		{"wrong host, untrusted root sent", certOpts{cn: "a.test", dns: []string{"a.test"}},
			func(l []byte) [][]byte { return [][]byte{l, p.interDER, p.rootDER} }, untrusted,
			"Host name does not match the certificate", "Untrusted root certificate in the chain"},
		{"wrong host, unknown issuer", certOpts{cn: "b.test", dns: []string{"b.test"}},
			func(l []byte) [][]byte { return [][]byte{l, p.interDER} }, untrusted,
			"Host name does not match the certificate", "Incomplete chain or unknown issuer"},
		{"expired, untrusted root", certOpts{cn: "c.test", notBefore: now.Add(-60 * day), notAfter: now.Add(-30 * time.Minute)},
			func(l []byte) [][]byte { return [][]byte{l, p.interDER, p.rootDER} }, untrusted,
			"Certificate expired", "Untrusted root certificate in the chain"},
		{"not yet valid, untrusted root", certOpts{cn: "d.test", notBefore: now.Add(day), notAfter: now.Add(60 * day)},
			func(l []byte) [][]byte { return [][]byte{l, p.interDER, p.rootDER} }, untrusted,
			"Certificate not yet valid", "Untrusted root certificate in the chain"},
		{"wrong host, trusted", certOpts{cn: "e.test", dns: []string{"e.test"}},
			func(l []byte) [][]byte { return [][]byte{l, p.interDER} }, p.pool,
			"Host name does not match the certificate", ""},
		// The issuers were not valid yet at the end of the leaf's life — an
		// expiry problem, no proof of distrust.
		{"expired before its issuers existed", certOpts{cn: "f.test", notBefore: now.Add(-60 * day), notAfter: now.Add(-30 * day)},
			func(l []byte) [][]byte { return [][]byte{l, p.interDER} }, p.pool,
			"Certificate expired", ""},
		{"expired, trusted", certOpts{cn: "g.test", notBefore: now.Add(-60 * day), notAfter: now.Add(-30 * time.Minute)},
			func(l []byte) [][]byte { return [][]byte{l, p.interDER} }, p.pool,
			"Certificate expired", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der, key := p.leaf(t, tc.o)
			srv := tlsServerWith(t, tc.chain(der), key, nil, nil)
			resp := inspectDiag(t, testCfg(t, tc.roots), srv.URL)
			if resp.SSL == nil || *resp.SSL.ErrorType != tc.wantType || resp.Error.Type != tc.wantType {
				t.Fatalf("verdict changed: %+v", resp.Error)
			}
			issues := issueText(resp.SSL.Issues)
			if tc.want == "" && strings.Contains(issues, marker) {
				t.Errorf("unexpected trust issue: %s", issues)
			}
			if tc.want != "" && (!strings.Contains(issues, marker) || !strings.Contains(issues, tc.want)) {
				t.Errorf("issues lack %q: %s", tc.want, issues)
			}
		})
	}

	t.Run("self-signed is reported once", func(t *testing.T) {
		_, key, der := newCert(t, certOpts{cn: "self-wrong-host.test", dns: []string{"self-wrong-host.test"}}, nil, nil)
		srv := tlsServerWith(t, [][]byte{der}, key, nil, nil)
		issues := issueText(inspectDiag(t, testCfg(t, untrusted), srv.URL).SSL.Issues)
		if !strings.Contains(issues, "self-signed") || strings.Contains(issues, marker) {
			t.Errorf("issues = %s", issues)
		}
	})
}

// -----------------------------------------------------------------------
// F10: a SHA-1 signature under a trusted root
// -----------------------------------------------------------------------

func TestV150_WeakSignatureUnderTrustedRoot(t *testing.T) {
	root, rootKey, rootDER := newCert(t, certOpts{cn: "Old Company CA", key: "rsa2048", isCA: true}, nil, nil)
	_, key, der := newCert(t, certOpts{cn: "sha1-leaf.test", key: "rsa2048", sigAlg: x509.SHA1WithRSA,
		ips: []net.IP{net.ParseIP("127.0.0.1")}}, root, rootKey)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	trustRoots = pool
	t.Cleanup(func() { trustRoots = nil })

	for name, chain := range map[string][][]byte{"leaf only": {der}, "leaf and root": {der, rootDER}} {
		t.Run(name, func(t *testing.T) {
			srv := tlsServerWith(t, chain, key, nil, nil)
			resp := inspectDiag(t, testCfg(t, pool), srv.URL)
			if resp.Error.Error != "tls_error" || resp.Error.Type != "TLS/SSL error" ||
				resp.Error.Message != "TLS certificate uses an insecure signature algorithm" {
				t.Errorf("error = %+v", resp.Error)
			}
			if s := resp.SSL; s == nil || *s.ErrorType != "TLS/SSL error" || *s.Error != "CA signature digest algorithm too weak" {
				t.Errorf("ssl = %+v", s)
			}
		})
	}

	t.Run("root not trusted", func(t *testing.T) {
		// No candidate authority, so Go gives no hint: plain distrust.
		srv := tlsServerWith(t, [][]byte{der}, key, nil, nil)
		if resp := inspectDiag(t, testCfg(t, x509.NewCertPool()), srv.URL); resp.Error.Type != "Incomplete chain or unknown issuer" {
			t.Errorf("error = %+v", resp.Error)
		}
	})

	t.Run("root sent but not trusted", func(t *testing.T) {
		// Go gives the hint for a served candidate as well; the missing trust
		// is the verdict all the same, and the weak signature an issue.
		trustRoots = x509.NewCertPool()
		defer func() { trustRoots = pool }()
		srv := tlsServerWith(t, [][]byte{der, rootDER}, key, nil, nil)
		resp := inspectDiag(t, testCfg(t, x509.NewCertPool()), srv.URL)
		if resp.Error.Type != "Untrusted root certificate in the chain" || resp.Error.Message != "TLS certificate signed by unknown authority" {
			t.Errorf("error = %+v", resp.Error)
		}
		if s := resp.SSL; s == nil || *s.Error != "Self-signed certificate in chain" || !strings.Contains(fmt.Sprint(s.Issues), "weak signature algorithm") {
			t.Errorf("ssl = %+v", s)
		}
	})

	t.Run("intermediate sent, root missing", func(t *testing.T) {
		inter, interKey, interDER := newCert(t, certOpts{cn: "Old Intermediate", key: "rsa2048", isCA: true}, root, rootKey)
		_, k, leaf := newCert(t, certOpts{cn: "sha1-inter.test", key: "rsa1024", sigAlg: x509.SHA1WithRSA,
			ips: []net.IP{net.ParseIP("127.0.0.1")}}, inter, interKey)
		srv := tlsServerWith(t, [][]byte{leaf, interDER}, k, nil, nil)
		if resp := inspectDiag(t, testCfg(t, pool), srv.URL); resp.Error.Type != "TLS/SSL error" {
			t.Errorf("trusted root: error = %+v", resp.Error)
		}
		trustRoots = x509.NewCertPool()
		defer func() { trustRoots = pool }()
		if resp := inspectDiag(t, testCfg(t, x509.NewCertPool()), srv.URL); resp.Error.Type != "Incomplete chain or unknown issuer" {
			t.Errorf("untrusted root: error = %+v", resp.Error)
		}
	})

	t.Run("the hint cannot be forged through a CA name", func(t *testing.T) {
		// Go's text quotes the candidate's name; the name must not decide.
		const evil = "insecure algorithm"
		notCA, notCAKey, notCADER := newCert(t, certOpts{cn: evil}, nil, nil)
		_, k, leaf := newCert(t, certOpts{cn: "forged.test", ips: []net.IP{net.ParseIP("127.0.0.1")}}, notCA, notCAKey)
		srv := tlsServerWith(t, [][]byte{leaf, notCADER}, k, nil, nil)
		cfg := testCfg(t, x509.NewCertPool())
		_, err := newUpstreamClient(cfg).Get(srv.URL)
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) || !strings.Contains(err.Error(), evil) {
			t.Skipf("Go gave no hint for this chain: %v", err)
		}
		if resp := inspectDiag(t, cfg, srv.URL); resp.Error.Type == "TLS/SSL error" {
			t.Errorf("error = %+v", resp.Error)
		}
	})
}

// -----------------------------------------------------------------------
// F11: the probe keeps the chain of a handshake that fails later
// -----------------------------------------------------------------------

func TestV150_ProbeKeepsChainOfMutualTLS12(t *testing.T) {
	p := newTestPKI(t)
	der, key := p.leaf(t, certOpts{cn: "mtls.test"})
	var requests atomic.Int32
	for name, version := range map[string]uint16{"TLSv1.2": tls.VersionTLS12, "TLSv1.3": tls.VersionTLS13} {
		t.Run(name, func(t *testing.T) {
			logged := captureLog(t)
			srv := tlsServerWith(t, [][]byte{der, p.interDER}, key, func(c *tls.Config) {
				c.MinVersion, c.MaxVersion = version, version
				c.ClientAuth = tls.RequireAnyClientCert
			}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
			resp := inspectDiag(t, testCfg(t, p.pool), srv.URL)
			if resp.Error.Error != "tls_error" || resp.Error.Type != "TLS/SSL error" {
				t.Errorf("error = %+v", resp.Error)
			}
			s := resp.SSL
			if s == nil {
				t.Fatal("ssl is null although the server sent its certificate")
			}
			if s.CertSource != "probe" || s.Protocol != name || s.Cipher == "" || len(s.Chain) != 2 || s.Verified {
				t.Errorf("certSource=%q protocol=%q cipher=%q chain=%d verified=%v", s.CertSource, s.Protocol, s.Cipher, len(s.Chain), s.Verified)
			}
			if version == tls.VersionTLS12 && !strings.Contains(logged.String(), "handshake failed after the certificate") {
				t.Errorf("the late handshake error is not logged: %s", logged.String())
			}
		})
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests reached the handler", n)
	}
}

// -----------------------------------------------------------------------
// F3, F15: connections that break after they were made
// -----------------------------------------------------------------------

func TestV150_AbortedHandshakeIsTLSError(t *testing.T) {
	for name, reset := range map[string]bool{"FIN": false, "RST": true} {
		t.Run(name, func(t *testing.T) {
			target := "https://" + abortServer(t, reset, nil, nil) + "/"
			cfg := testCfg(t, nil)

			resp := inspectDiag(t, cfg, target)
			if resp.Error.Error != "tls_error" || resp.Error.Type != "TLS/SSL error" || resp.Error.Status != 502 ||
				resp.Error.Message != "TLS handshake failed" {
				t.Errorf("/inspect error = %+v", resp.Error)
			}
			if resp.SSL != nil {
				t.Errorf("no certificate was ever sent, ssl = %+v", resp.SSL)
			}

			pe := decodeProxyError(t, doProxy(t, cfg, http.MethodGet, target, "", nil))
			if pe.Error != "tls_error" || pe.Type != "TLS/SSL error" {
				t.Errorf("/proxy error = %+v", pe)
			}
			page := decodePage(t, doPage(t, cfg, target, "&diag=1"))
			if page.Error == nil || page.Error.Error != "tls_error" || page.RedirectChain[0].ErrorType != "TLS/SSL error" {
				t.Errorf("/page error = %+v", page.Error)
			}
		})
	}
}

// The case the probe exists for: a legacy server that drops a modern
// ClientHello but talks to one that still offers TLS 1.0.
func TestV150_ProbeRunsAfterAbortedHandshake(t *testing.T) {
	_, key, der := newCert(t, certOpts{cn: "legacy-reset.test", key: "rsa2048"}, nil, nil)
	offersTLS10 := func(hello []byte) bool {
		// supported_versions extension (0x002b) listing 0x0301.
		i := bytes.Index(hello, []byte{0x00, 0x2b, 0x00})
		if i < 0 || i+5 > len(hello) {
			return false
		}
		end := min(i+5+int(hello[i+4]), len(hello))
		return bytes.Contains(hello[i+5:end], []byte{0x03, 0x01})
	}
	addr := abortServer(t, true, offersTLS10, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	})
	resp := inspectDiag(t, testCfg(t, nil), "https://"+addr+"/")
	if resp.Error.Error != "tls_error" {
		t.Fatalf("error = %+v", resp.Error)
	}
	if resp.SSL == nil || resp.SSL.Protocol != "TLSv1" || resp.SSL.CertSource != "probe" || resp.SSL.Verified {
		t.Errorf("the probe should have read the certificate: %+v", resp.SSL)
	}
}

func TestV150_ResetAfterConnect(t *testing.T) {
	target := "http://" + abortServer(t, true, nil, nil) + "/"
	pe := decodeProxyError(t, doProxy(t, testCfg(t, nil), http.MethodGet, target, "", nil))
	if pe.Error != "connection_error" || pe.Status != 502 ||
		pe.Message != "connection to upstream host was interrupted" || pe.Type != "Connection interrupted" {
		t.Errorf("error = %+v", pe)
	}

	// Nothing listening: still "could not connect".
	pe = decodeProxyError(t, doProxy(t, testCfg(t, nil), http.MethodGet, closedPortURL(t), "", nil))
	if pe.Error != "connection_error" || pe.Message != "could not connect to upstream host" || pe.Type != "Could not connect to host" {
		t.Errorf("refused: error = %+v", pe)
	}
}

// Never tls_error: timeouts, cancellation, blocked targets, a handshake that
// never started, and a failure on a connection other than the handshake's.
func TestV150_HandshakeRefinementIsNarrow(t *testing.T) {
	reset := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
	wrap := func(err error) error { return &url.Error{Op: "Get", URL: "https://x.test/", Err: err} }
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()

	for _, tc := range []struct {
		name  string
		ctx   context.Context
		hooks func(*httptrace.ClientTrace)
		err   error
		want  string
	}{
		{"reset during the handshake", context.Background(),
			func(h *httptrace.ClientTrace) {
				h.TLSHandshakeStart()
				h.TLSHandshakeDone(tls.ConnectionState{}, reset)
			}, reset, "tls_error"},
		{"no handshake", context.Background(), func(*httptrace.ClientTrace) {}, reset, "connection_error"},
		{"handshake succeeded", context.Background(),
			func(h *httptrace.ClientTrace) { h.TLSHandshakeStart(); h.TLSHandshakeDone(tls.ConnectionState{}, nil) }, reset, "connection_error"},
		{"own handshake failed, another connection served", context.Background(),
			func(h *httptrace.ClientTrace) {
				h.TLSHandshakeStart()
				h.GotConn(httptrace.GotConnInfo{Conn: conn, Reused: true})
				h.TLSHandshakeDone(tls.ConnectionState{}, io.EOF)
			}, io.EOF, "upstream_error"},
		{"request cancelled", cancelled,
			func(h *httptrace.ClientTrace) {
				h.TLSHandshakeStart()
				h.TLSHandshakeDone(tls.ConnectionState{}, reset)
			}, reset, "connection_error"},
		{"timeout", context.Background(), func(h *httptrace.ClientTrace) {
			h.TLSHandshakeStart()
			h.TLSHandshakeDone(tls.ConnectionState{}, fakeTimeoutError{})
		}, fakeTimeoutError{}, "timeout"},
		{"timed-out read", context.Background(), func(h *httptrace.ClientTrace) {
			h.TLSHandshakeStart()
			h.TLSHandshakeDone(tls.ConnectionState{}, &net.OpError{Op: "read", Err: fakeTimeoutError{}})
		}, &net.OpError{Op: "read", Err: fakeTimeoutError{}}, "timeout"},
		{"blocked", context.Background(), func(*httptrace.ClientTrace) {}, &net.OpError{Op: "dial", Err: errBlockedTarget}, "blocked_target"},
	} {
		ct := &connTrace{}
		tc.hooks(httptrace.ContextClientTrace(ct.attach(context.Background())))
		if code, _ := classifyUpstreamError(ct.refineError(tc.ctx, wrap(tc.err))); code != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, code, tc.want)
		}
	}
}

// -----------------------------------------------------------------------
// F16: connTrace
// -----------------------------------------------------------------------

// addrConn is a net.Conn that only knows its remote address.
type addrConn struct {
	net.Conn
	remote string
}

func (c addrConn) RemoteAddr() net.Addr {
	a, _ := net.ResolveTCPAddr("tcp", c.remote)
	return a
}

func TestV150_ConnTrace_HappyEyeballs(t *testing.T) {
	const v6, v4 = "[2001:db8::1]:443", "192.0.2.1:443"
	ct := &connTrace{}
	h := httptrace.ContextClientTrace(ct.attach(context.Background()))
	h.ConnectStart("tcp", v6)
	time.Sleep(60 * time.Millisecond)
	h.ConnectStart("tcp", v4) // the fallback starts late …
	h.ConnectDone("tcp", v6, nil)
	h.ConnectDone("tcp", v4, nil) // … and still connects, after IPv6 has won

	if ip := ct.remoteIP(); ip != "2001:db8::1" {
		t.Errorf("remoteIP = %q before GotConn, want the first connection made", ip)
	}
	if ms := ct.timingMap(time.Now())["tcpConnect"]; ms < 60 {
		t.Errorf("tcpConnect = %v ms, want the winner's own dial (>= 60)", ms)
	}

	// GotConn has the last word, also over a loser that reports even later.
	h.GotConn(httptrace.GotConnInfo{Conn: addrConn{remote: v4}})
	h.ConnectDone("tcp", v6, nil)
	if ip := ct.remoteIP(); ip != "192.0.2.1" {
		t.Errorf("remoteIP = %q, want the connection that was used", ip)
	}
}

// Parallel requests to one HTTP/2 host may share a connection. The one that
// did not dial still knows whom it talks to.
func TestV150_ConnTrace_SharedHTTP2Connection(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond) // keeps the connection busy for the others to join
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	cfg := testCfg(t, pool)
	client := newUpstreamClient(cfg)
	req := httptest.NewRequest(http.MethodGet, "/inspect", nil)

	var wg sync.WaitGroup
	for i := range 200 {
		wg.Go(func() {
			time.Sleep(time.Duration(i) * 200 * time.Microsecond)
			resp, ct, _, err := doTraced(context.Background(), client, http.MethodGet, srv.URL, req, nil)
			if err != nil {
				t.Errorf("request %d: %v", i, err)
				return
			}
			resp.Body.Close()
			if ip := ct.remoteIP(); ip != "127.0.0.1" {
				t.Errorf("request %d: ip = %q", i, ip)
			}
		})
	}
	wg.Wait()

	// A request on its own dials and reports every phase it went through.
	resp, own, start, err := doTraced(context.Background(), client, http.MethodGet, srv.URL, req, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 || own.timingMap(start)["sslHandshake"] == 0 || own.phases().connectDone.IsZero() {
		t.Errorf("own connection (%s): timing = %v", resp.Proto, own.timingMap(start))
	}

	// The same without a race: a request that is handed a finished connection.
	ct := &connTrace{}
	h := httptrace.ContextClientTrace(ct.attach(context.Background()))
	h.GotConn(httptrace.GotConnInfo{Conn: addrConn{remote: "192.0.2.7:443"}, Reused: true})
	if ip := ct.remoteIP(); ip != "192.0.2.7" {
		t.Errorf("shared connection: ip = %q", ip)
	}
}

// -----------------------------------------------------------------------
// F4, F5: names OpenSSL knows
// -----------------------------------------------------------------------

func TestV150_FormatDN_MoreShortNames(t *testing.T) {
	var names []pkix.AttributeTypeAndValue
	for _, a := range []struct {
		oid   asn1.ObjectIdentifier
		value string
	}{
		{asn1.ObjectIdentifier{2, 5, 4, 6}, "DE"},
		{asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, "u1"},
		{asn1.ObjectIdentifier{2, 5, 4, 12}, "Dr"},
		{asn1.ObjectIdentifier{2, 5, 4, 13}, "d"},
		{asn1.ObjectIdentifier{2, 5, 4, 41}, "n"},
		{asn1.ObjectIdentifier{2, 5, 4, 43}, "I"},
		{asn1.ObjectIdentifier{2, 5, 4, 46}, "q"},
		{asn1.ObjectIdentifier{2, 5, 4, 65}, "ps"},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 2}, "un"},
		{asn1.ObjectIdentifier{2, 5, 4, 3}, "dn"},
	} {
		names = append(names, pkix.AttributeTypeAndValue{Type: a.oid, Value: a.value})
	}
	cert, _, _ := newCert(t, certOpts{extraNames: names}, nil, nil)
	// Printed by PHP's openssl_x509_parse() for the same subject.
	want := "C=DE, UID=u1, title=Dr, description=d, name=n, initials=I, dnQualifier=q, pseudonym=ps, unstructuredName=un, CN=dn"
	if got := formatDN(cert.Subject); got != want {
		t.Errorf("formatDN = %q\n     want %q", got, want)
	}
}

func TestV150_MLDSAKey(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatalf("generate %s: %v", params, err)
		}
		slot := "ML-DSA leaf " + params.String()
		testKeysMu.Lock()
		testKeys["mldsa/"+slot+"|"] = crypto.Signer(key)
		testKeysMu.Unlock()
		leaf, _, der := newCert(t, certOpts{cn: slot, key: "mldsa", ips: []net.IP{net.ParseIP("127.0.0.1")}}, nil, nil)
		pool := x509.NewCertPool()
		pool.AddCert(leaf)
		srv := tlsServerWith(t, [][]byte{der}, key, nil, nil)

		s := decodeInspect(t, doInspect(t, testCfg(t, pool), srv.URL, "")).SSL
		if s == nil || !s.Verified {
			t.Fatalf("%s: expected a verified connection", params)
		}
		if got, want := s.Chain[0].Key, params.String(); got != want || want != fmt.Sprint(leaf.SignatureAlgorithm) {
			t.Errorf("key = %q, want %q", got, want)
		}
	}
	if desc, _ := describePublicKey(&x509.Certificate{PublicKey: (*mldsa.PublicKey)(nil)}); desc != "Unknown" {
		t.Errorf("nil key: %q", desc)
	}
}
