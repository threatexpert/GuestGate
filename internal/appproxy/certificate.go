package appproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"
	"guestgate/internal/routing"
	"guestgate/internal/upstream"
)

const (
	maxCertFlows = 16
	headerLimit  = 32 << 10
	ocspLimit    = 16 << 10
)

// CertificateEndpoint is only considered for guest connections outside
// the explicit proxy, after local services and FakeIP destination recovery.
func (s *Server) CertificateEndpoint(routes *upstream.GuestRoutes, src, dst netip.AddrPort, target string) *Endpoint {
	if !routes.AutoCertificate || dst.Port() != 80 || routes.Target(target) != routing.Proxy {
		return nil
	}
	return &Endpoint{server: s, src: src, dst: dst, certificateTarget: target}
}

type certRequest struct {
	kind string
	ocsp *ocsp.Request
	body []byte
}

// A product token helps identify Windows file downloads. It is never
// sufficient to authorize a request, nor is any Windows version assumed.
func cryptoAPI(ua string) bool {
	token, _, _ := strings.Cut(ua, " ")
	name, version, ok := strings.Cut(token, "/")
	if !ok || !strings.EqualFold(name, "Microsoft-CryptoAPI") || len(version) > 32 {
		return false
	}
	for part := range strings.SplitSeq(version, ".") {
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return false
		}
	}
	return true
}

func accepts(h http.Header, media string) bool {
	for _, line := range h.Values("Accept") {
		for part := range strings.SplitSeq(line, ",") {
			typ, params, err := mime.ParseMediaType(part)
			if err == nil && typ == media && params["q"] != "0" {
				return true
			}
		}
	}
	return false
}

func classifyCertificate(req *http.Request) *certRequest {
	if req.ProtoMajor != 1 || req.URL.IsAbs() || req.URL.Host != "" || !strings.HasPrefix(req.RequestURI, "/") ||
		strings.HasPrefix(req.RequestURI, "//") || len(req.RequestURI) > 8192 || len(req.TransferEncoding) > 0 ||
		req.Header.Get("Upgrade") != "" || req.Header.Get("Expect") != "" || req.Header.Get("Range") != "" {
		return nil
	}

	var der []byte
	var body []byte
	switch req.Method {
	case http.MethodGet:
		if req.ContentLength != 0 {
			return nil
		}
		win := cryptoAPI(req.UserAgent())
		switch strings.ToLower(path.Ext(req.URL.Path)) {
		case ".crl":
			if win || accepts(req.Header, "application/pkix-crl") {
				return &certRequest{kind: "CRL"}
			}
		case ".cer", ".crt", ".p7c", ".p7b":
			if win || accepts(req.Header, "application/pkix-cert") || accepts(req.Header, "application/pkcs7-mime") {
				return &certRequest{kind: "AIA"}
			}
		}
		// RFC 6960 appendix A.1.1: URL-escaped base64 DER in the last path component.
		escaped := req.URL.EscapedPath()
		data, err := url.PathUnescape(escaped[strings.LastIndexByte(escaped, '/')+1:])
		if err != nil || len(data) == 0 {
			return nil
		}
		der, err = base64.StdEncoding.Strict().DecodeString(data)
		if err != nil {
			return nil
		}
	case http.MethodPost:
		typ, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
		if err != nil || typ != "application/ocsp-request" || req.ContentLength <= 0 || req.ContentLength > ocspLimit {
			return nil
		}
		body = make([]byte, req.ContentLength)
		if _, err = io.ReadFull(req.Body, body); err != nil {
			return nil
		}
		der = body
	default:
		return nil
	}
	query, err := ocsp.ParseRequest(der)
	if err != nil || query.SerialNumber == nil || query.SerialNumber.Sign() < 0 ||
		len(query.IssuerNameHash) != query.HashAlgorithm.Size() || len(query.IssuerKeyHash) != query.HashAlgorithm.Size() {
		return nil
	}
	return &certRequest{kind: "OCSP", ocsp: query, body: body}
}

// Pin the TCP destination to the guest's original address. A virtual host
// header cannot redirect the connection or override a blocked domain.
func certificateHost(authority, target string) (string, bool) {
	host := authority
	if strings.Contains(authority, ":") {
		var port string
		var err error
		host, port, err = net.SplitHostPort(authority)
		if err != nil {
			if !strings.HasPrefix(authority, "[") || !strings.HasSuffix(authority, "]") {
				return "", false
			}
			host = authority[1 : len(authority)-1]
		} else if port != "80" {
			return "", false
		}
	}
	if strings.HasPrefix(authority, "[") {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return "", false
		}
	}
	if !routing.ValidHost(host) {
		return "", false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	dst, port, err := net.SplitHostPort(target)
	if err != nil || port != "80" {
		return "", false
	}
	if ip, err := netip.ParseAddr(dst); err == nil {
		if literal, err := netip.ParseAddr(host); err == nil && literal.Unmap() != ip.Unmap() {
			return "", false
		}
	} else if !strings.EqualFold(host, dst) {
		return "", false
	}
	return net.JoinHostPort(host, "80"), true
}

func (e *Endpoint) serveCertificate(ctx context.Context, guest net.Conn) {
	s := e.server
	if s.certificateFlows.Add(1) > maxCertFlows {
		s.certificateFlows.Add(-1)
		return
	}
	defer s.certificateFlows.Add(-1)
	guest.SetDeadline(time.Now().Add(6 * time.Second))
	req, err := http.ReadRequest(bufio.NewReader(io.LimitReader(guest, headerLimit)))
	if err != nil {
		return
	}
	host, ok := certificateHost(req.Host, e.certificateTarget)
	if !ok {
		failHTTP(guest, 403)
		return
	}
	request := classifyCertificate(req)
	if request == nil {
		failHTTP(guest, 403)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	guest.SetDeadline(deadline)
	// One request per connection. The upstream leg uses a fresh request and
	// never inherits guest cookies, credentials, upgrades or proxy headers.
	upstreamConn, err := s.Client.DialCertificateTCP(ctx, e.certificateTarget, host, e.src.String())
	if err != nil {
		if s.CertificateLog != nil {
			s.CertificateLog(request.kind + " " + host + " · 证书请求连接失败")
		}
		failHTTP(guest, 502)
		return
	}
	defer upstreamConn.Close()
	upstreamConn.BindAbort(func() { guest.Close() })
	stop := context.AfterFunc(ctx, func() { upstreamConn.Close() })
	defer stop()
	upstreamConn.SetDeadline(deadline)
	data, contentType := request.exchange(req, upstreamConn)
	if s.CertificateLog != nil {
		result := " · 上游代理"
		if data == nil {
			result = " · 证书响应无效或请求失败"
		}
		s.CertificateLog(request.kind + " " + host + result)
	}
	if data == nil {
		failHTTP(guest, 502)
		return
	}
	io.WriteString(guest, "HTTP/1.1 200 OK\r\nContent-Type: "+contentType+"\r\nContent-Length: "+strconv.Itoa(len(data))+"\r\nConnection: close\r\n\r\n")
	guest.Write(data)
}

func (q *certRequest) exchange(req *http.Request, c net.Conn) ([]byte, string) {
	out := &http.Request{Method: req.Method, Host: req.Host, URL: req.URL, Header: make(http.Header), Close: true}
	out.Header.Set("Accept-Encoding", "identity")
	if cryptoAPI(req.UserAgent()) {
		token, _, _ := strings.Cut(req.UserAgent(), " ")
		out.Header.Set("User-Agent", token)
	}
	limit := int64(2 << 20)
	switch q.kind {
	case "CRL":
		limit = 16 << 20
		out.Header.Set("Accept", "application/pkix-crl, */*")
	case "AIA":
		out.Header.Set("Accept", "application/pkix-cert, application/pkcs7-mime, */*")
	case "OCSP":
		limit = 256 << 10
		out.Header.Set("Accept", "application/ocsp-response")
		if q.body != nil {
			out.Body = io.NopCloser(bytes.NewReader(q.body))
			out.ContentLength = int64(len(q.body))
			out.Header.Set("Content-Type", "application/ocsp-request")
		}
	}
	if err := out.Write(c); err != nil {
		return nil, ""
	}
	limited := &io.LimitedReader{R: c, N: headerLimit}
	resp, err := http.ReadResponse(bufio.NewReader(limited), out)
	if err != nil || resp.StatusCode != 200 || resp.ContentLength > limit || resp.Header.Get("Content-Encoding") != "" {
		return nil, ""
	}
	limited.N = limit + (64 << 10)
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit || limited.N == 0 {
		return nil, ""
	}
	resp.Body.Close()
	if typ := q.responseType(data); typ != "" {
		return data, typ
	}
	return nil, ""
}

// Check the wire format only. The guest remains responsible for the issuer,
// signatures, freshness and revocation decision. Never synthesize a result.
func (q *certRequest) responseType(data []byte) string {
	switch q.kind {
	case "CRL":
		if list, err := x509.ParseRevocationList(data); err == nil && bytes.Equal(list.Raw, data) {
			return "application/pkix-crl"
		}
	case "AIA":
		if ca, err := x509.ParseCertificate(data); err == nil && ca.IsCA {
			return "application/pkix-cert"
		}
		if certsOnly(data) {
			return "application/pkcs7-mime"
		}
	case "OCSP":
		if resp, err := ocsp.ParseResponse(data, nil); err == nil && resp.SerialNumber != nil && resp.SerialNumber.Cmp(q.ocsp.SerialNumber) == 0 {
			return "application/ocsp-response"
		}
	}
	return ""
}
