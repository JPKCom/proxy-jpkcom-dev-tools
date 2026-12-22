package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Tests for the TLS findings of the v1.5.0 audit. Helpers (newCert, testCfg,
// tlsServerWith, …) are in main_test.go.

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------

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
