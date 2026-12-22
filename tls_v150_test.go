package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net"
	"strings"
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
