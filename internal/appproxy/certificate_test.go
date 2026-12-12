package appproxy

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
	"golang.org/x/net/dns/dnsmessage"
	"guestgate/internal/routing"
)

func certificateFixtures(t *testing.T) (cert, crl, query, reply []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(73), Subject: pkix.Name{CommonName: "Test Issuer"},
		NotBefore: now, NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCRLSign | x509.KeyUsageCertSign,
	}
	cert, err = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	crl, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
	}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	query, err = ocsp.CreateRequest(ca, ca, nil)
	if err != nil {
		t.Fatal(err)
	}
	reply, err = ocsp.CreateResponse(ca, ca, ocsp.Response{
		Status: ocsp.Revoked, SerialNumber: ca.SerialNumber, ThisUpdate: now,
		NextUpdate: now.Add(time.Hour), RevokedAt: now,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func certExchange(t *testing.T, e *Endpoint, raw string, code int, want []byte) {
	t.Helper()
	c, guest := net.Pipe()
	defer c.Close()
	ctx := t.Context()
	go func() {
		defer guest.Close()
		e.Serve(ctx, guest)
	}()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != code || !bytes.Equal(body, want) || resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("status %d (%v), body %d bytes, want %d and %d bytes", resp.StatusCode, err, len(body), code, len(want))
	}
}

func TestCertificateHTTP(t *testing.T) {
	cert, crl, query, reply := certificateFixtures(t)
	var connects atomic.Int32
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, outer *http.Request) {
		connects.Add(1)
		if outer.Method != "CONNECT" || outer.Host != "192.0.2.8:80" {
			t.Errorf("unexpected upstream dial %s %s", outer.Method, outer.Host)
			w.WriteHeader(400)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		req, err := http.ReadRequest(rw.Reader)
		if err != nil {
			t.Error(err)
			return
		}
		defer req.Body.Close()
		if req.Host != "issuer.test" || req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" || !req.Close {
			t.Errorf("unexpected headers %q %v", req.Host, req.Header)
		}
		data := reply
		switch req.URL.Path {
		case "/test.crl":
			data = crl
		case "/ca.CRT":
			data = cert
		case "/bad.crl":
			data = []byte("<html>private response</html>")
		case "/redirect.crl":
			io.WriteString(c, "HTTP/1.1 302 Found\r\nLocation: http://other.test/\r\nContent-Length: 0\r\n\r\n")
			return
		case "/ocsp":
			body, err := io.ReadAll(req.Body)
			if err != nil || !bytes.Equal(query, body) || req.Header.Get("Content-Type") != "application/ocsp-request" {
				t.Error("invalid OCSP POST", err)
			}
		}
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nSet-Cookie: unwanted\r\nContent-Length: %d\r\n\r\n", len(data))
		c.Write(data)
	}))
	defer p.Close()
	s := newServer(t, p.URL, "BLOCK denied.test:80")
	mode := routing.AppProxy{Enabled: true, AutoCertificate: true}
	if err := s.Client.ConfigureMode(s.Client.Routes().Rules, false, mode, netip.MustParsePrefix("10.0.0.0/24"), gateway); err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddrPort("192.0.2.8:80")
	e := s.CertificateEndpoint(s.Client.Routes(), guestIP, dst, dst.String())
	if e == nil {
		t.Fatal("missing endpoint")
	}
	get := func(path, h string) string {
		return "GET " + path + " HTTP/1.1\r\nHost: issuer.test\r\nCookie: secret\r\nAuthorization: private\r\n" + h + "\r\n\r\n"
	}
	post := func(body []byte) string {
		return fmt.Sprintf("POST /ocsp HTTP/1.1\r\nHost: issuer.test\r\nContent-Type: application/ocsp-request\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}
	win := "User-Agent: Microsoft-CryptoAPI/11.2.3"
	for _, bad := range []string{get("/", win), get("/name.crl", "User-Agent: Browser/10.0"), get("/name.crl", win+"\r\nRange: bytes=0-1"), get("/ca.cer", "User-Agent: Microsoft-CryptoAPI/nope"), post([]byte("fake")), strings.Replace(get("/test.crl", win), "issuer.test", "other.test:81", 1)} {
		certExchange(t, e, bad, 403, nil)
	}
	certExchange(t, e, strings.Replace(get("/test.crl", win), "issuer.test", "denied.test", 1), 502, nil)
	if connects.Load() != 0 {
		t.Fatal("unqualified request went upstream")
	}
	certExchange(t, e, get("/test.crl", win), 200, crl)
	certExchange(t, e, get("/ca.CRT", "User-Agent: Microsoft-CryptoAPI/6.3"), 200, cert)
	certExchange(t, e, get("/ca.CRT", "Accept: application/pkix-cert"), 200, cert)
	certExchange(t, e, post(query), 200, reply)
	certExchange(t, e, get("/check/"+url.QueryEscape(base64.StdEncoding.EncodeToString(query)), "Accept: */*"), 200, reply)
	certExchange(t, e, get("/bad.crl", win), 502, nil)
	certExchange(t, e, get("/redirect.crl", win), 502, nil)
	if err := s.Client.UpdateRoutingRules("BLOCK 192.0.2.8:80"); err != nil {
		t.Fatal(err)
	}
	certExchange(t, e, get("/test.crl", win), 502, nil)
	if connects.Load() != 7 {
		t.Fatal("unexpected upstream dials", connects.Load())
	}
}

func TestCertificateRoutePriority(t *testing.T) {
	s := newServer(t, "http://127.0.0.1:1", "BLOCK blocked.test:80\nDIRECT direct.test:80\nDIRECT 192.0.2.7:80")
	dst := netip.MustParseAddrPort("192.0.2.8:80")
	for _, mode := range []routing.AppProxy{{Enabled: true}, {AutoCertificate: true}, {Enabled: true, AutoCertificate: true}} {
		if err := s.Client.ConfigureMode(s.Client.Routes().Rules, true, mode, netip.MustParsePrefix("10.0.0.0/24"), gateway); err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{"issuer.test:80", "direct.test:80", "blocked.test:80", "192.0.2.7:80", "issuer.test:443"} {
			peer := dst
			if strings.HasSuffix(target, ":443") {
				peer = netip.AddrPortFrom(dst.Addr(), 443)
			}
			got := s.CertificateEndpoint(s.Client.Routes(), guestIP, peer, target) != nil
			if got != (mode.Enabled && mode.AutoCertificate && target == "issuer.test:80") {
				t.Fatal(mode, target, got)
			}
		}
	}
	for _, host := range []string{"unrelated.test", "issuer.test:81", "[issuer.test]:80", ""} {
		if _, ok := certificateHost(host, "issuer.test:80"); ok {
			t.Fatal("accepted wrong host", host)
		}
	}
	if _, ok := certificateHost("ISSUER.test:80", "issuer.test:80"); !ok {
		t.Fatal("rejected matching FakeIP domain")
	}
}

func TestCertificateCMS(t *testing.T) {
	cert, _, _, _ := certificateFixtures(t)
	// Construct a certs-only SignedData object with an independent encoder.
	wrap := func(class, tag int, body ...[]byte) []byte {
		out, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: bytes.Join(body, nil)})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	container := func(embedded []byte) []byte {
		signedOID, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})
		dataOID, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})
		version, _ := asn1.Marshal(1)
		emptySet := wrap(asn1.ClassUniversal, asn1.TagSet)
		content := wrap(asn1.ClassUniversal, asn1.TagSequence, dataOID, embedded)
		signed := wrap(asn1.ClassUniversal, asn1.TagSequence, version, emptySet, content, wrap(asn1.ClassContextSpecific, 0, cert), emptySet)
		return wrap(asn1.ClassUniversal, asn1.TagSequence, signedOID, wrap(asn1.ClassContextSpecific, 0, signed))
	}
	if !certsOnly(container(nil)) || certsOnly(container([]byte{4, 1, 42})) || certsOnly(append(container(nil), 0)) {
		t.Fatal("unexpected CMS classification")
	}
}

func TestAppModeSyntheticProxyTarget(t *testing.T) {
	s := newServer(t, "http://127.0.0.1:1", "BLOCK denied.test:443")
	q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("denied.test."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	b, ok := s.Client.Routes().FakeIPs.Answer(t.Context(), wire, false)
	if !ok || q.Unpack(b) != nil || len(q.Answers) != 1 {
		t.Fatal(q)
	}
	ip := netip.AddrFrom4(q.Answers[0].Body.(*dnsmessage.AResource).A)
	peer := netip.AddrPortFrom(ip, 443).String()
	if got := s.resolveTarget(peer); got != "denied.test:443" {
		t.Fatal(got)
	}
	if response := handshake(t, open(t, s), 1, peer); response[1] != 2 {
		t.Fatal(response)
	}
}
