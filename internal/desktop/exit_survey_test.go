package desktop

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/text/encoding/simplifiedchinese"

	"guestgate/internal/upstream"
)

func TestExitWavesKeepEarlierRequests(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	started := make(chan string, 4)
	release := make(chan struct{})
	results := make(chan exitEvent, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		surveyGroup(ctx, []string{"a", "b", "c", "d"}, 2, 100*time.Millisecond, func(ctx context.Context, s string) (exitInfo, error) {
			started <- s
			if s == "a" || s == "b" {
				select {
				case <-release:
				case <-ctx.Done():
					return exitInfo{}, ctx.Err()
				}
			}
			return exitInfo{IP: "8.8.8.8", Source: s}, nil
		}, results)
	}()
	first := []string{<-started, <-started}
	slices.Sort(first)
	if strings.Join(first, "") != "ab" {
		t.Fatal(first)
	}
	select {
	case s := <-started:
		t.Fatalf("early backup %s", s)
	case <-time.After(20 * time.Millisecond):
	}
	for range 2 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("no backup")
		}
	}
	close(release)
	<-done
	if len(results) != 4 {
		t.Fatalf("lost late result: %d", len(results))
	}
}

func TestSuccessfulWaveSkipsBackups(t *testing.T) {
	out := make(chan exitEvent, 4)
	surveyGroup(t.Context(), []string{"a", "b", "c", "d"}, 2, time.Hour, func(_ context.Context, s string) (exitInfo, error) {
		if s == "b" {
			return exitInfo{}, errors.New("failed")
		}
		return exitInfo{Source: s}, nil
	}, out)
	if len(out) != 2 {
		t.Fatal(len(out))
	}
}

func TestCrossGroupExitWarnings(t *testing.T) {
	p := ExitPrompt{Observations: []exitInfo{{IP: "1.2.3.4", Source: "ip9.com.cn"}}}
	p.compare()
	if p.Mismatch || !strings.Contains(p.Comparison, "未完成") {
		t.Fatal(p)
	}
	p.Observations = append(p.Observations, exitInfo{IP: "1.2.3.4", Source: "ipinfo.io"})
	p.compare()
	if p.Mismatch || !strings.Contains(p.Comparison, "一致") {
		t.Fatal(p)
	}
	p.Observations = append(p.Observations, exitInfo{IP: "8.8.8.8", Source: "ifconfig.co"})
	p.compare()
	if !p.Mismatch {
		t.Fatal("late mismatch missed")
	}
}

func TestLocalProxyLoopbackProof(t *testing.T) {
	for _, mode := range []string{"forward", "lan-forward", "fake-success", "refused"} {
		t.Run(mode, func(t *testing.T) {
			host := "127.0.0.1"
			if mode == "lan-forward" {
				_, host, _ = localProbeTargets("127.0.0.1:1080", "")
				if host == "" {
					t.Skip("无已分配的局域网 IPv4")
				}
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if mode == "refused" {
					w.WriteHeader(403)
					return
				}
				if r.Method != "CONNECT" {
					t.Error(r.Method)
					return
				}
				ip, _, err := net.SplitHostPort(r.Host)
				if err != nil || ip != host {
					t.Error(r.Host)
					return
				}
				conn, buf, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				buf.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
				buf.Flush()
				if mode == "fake-success" {
					conn.Write([]byte("incorrect"))
					return
				}
				dest, err := net.DialTimeout("tcp", r.Host, time.Second)
				if err != nil {
					return
				}
				defer dest.Close()
				go io.Copy(dest, conn)
				io.Copy(conn, dest)
			}))
			defer server.Close()
			up, err := upstream.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			result := probeLocalPort(ctx, host, up.DialContext)
			if mode == "lan-forward" {
				t.Log(result)
				if result.State != "risk" {
					// Some hosts transparently redirect even connections to their own
					// LAN IP. Verify this separately before skipping a positive test.
					ctx, stop := context.WithTimeout(t.Context(), time.Second)
					defer stop()
					d := new(net.Dialer)
					baseline := probeLocalPort(ctx, host, d.DialContext)
					if baseline.State != "risk" {
						t.Skipf("本机直接连接同一 LAN 地址也未收到反馈：%s", host)
					}
				}
			}
			want := "clear"
			if mode == "forward" || mode == "lan-forward" {
				want = "risk"
			}
			if result.State != want || result.Address != host {
				t.Fatal(result)
			}
		})
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	result := probeLocalPort(ctx, "127.0.0.1", func(ctx context.Context, _, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() })
	if time.Since(start) > 3500*time.Millisecond || result.State != "clear" {
		t.Fatal(result, time.Since(start))
	}
	for _, address := range []string{"192.168.0.1:80", "proxy.example:1080", "10.0.0.1:1080"} {
		if loopbackHost(address) != "" {
			t.Fatal(address)
		}
	}
	for _, address := range []string{"127.1.2.3:80", "[::1]:80", "localhost:1080"} {
		if loopbackHost(address) == "" {
			t.Fatal(address)
		}
	}
}

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
func TestCNExitProviders(t *testing.T) {
	for source, body := range map[string]string{"https://ip9.com.cn/get": `{"data":{"ip":"8.8.8.8","country":"美国","prov":"加州"}}`, "https://ip.ustc.edu.cn/myip.php": `{"myip":"8.8.8.8","desc":"美国\t加州"}`} {
		client := &http.Client{Transport: fixtureTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		info, err := readExit(t.Context(), client, source)
		u, _ := url.Parse(source)
		if err != nil || info.IP != "8.8.8.8" || info.Location != "美国 · 加州" || info.Source != u.Host {
			t.Fatalf("%+v %v", info, err)
		}
	}
}

func TestPacificExitLocation(t *testing.T) {
	const source = "https://whois.pconline.com.cn/ipJson.jsp?json=true"
	for _, tc := range []struct {
		charset, fields, location string
		legacy                    bool
	}{
		{"GBK", `"pro":"","addr":" 美国加州"`, "美国加州", true},
		{"GB2312", `"pro":"广东省","city":"广州市","addr":"广东省广州市 电信"`, "广东省广州市 电信", true},
		{"", `"pro":"广东省","city":"广州市","region":"天河区"`, "广东省 · 广州市 · 天河区", true},
		{"UTF-8", `"addr":"中国上海"`, "中国上海", false},
		{"GB18030", `"addr":"  "`, "归属地未知", true},
	} {
		body := `{"ip":"8.8.8.8",` + tc.fields + "}"
		if tc.legacy {
			var err error
			body, err = simplifiedchinese.GB18030.NewEncoder().String(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		client := &http.Client{Transport: fixtureTransport(func(*http.Request) (*http.Response, error) {
			header := make(http.Header)
			if tc.charset != "" {
				header.Set("Content-Type", "text/html; charset="+tc.charset)
			}
			return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		got, err := readExit(t.Context(), client, source)
		if err != nil || got.Location != tc.location || got.IP != "8.8.8.8" {
			t.Fatalf("charset %q: got %+v, error %v", tc.charset, got, err)
		}
	}
}

func TestLocalTargetsUseOnlyOwnedLANAddresses(t *testing.T) {
	lan := []lanAddress{{netip.MustParseAddr("192.168.7.1"), "VMware Network Adapter VMnet1"}, {netip.MustParseAddr("192.168.1.20"), "Ethernet"}}
	for _, tc := range []struct{ loop, proxy, wantLoop, wantLAN string }{
		{"127.0.0.1", "127.0.0.1", "127.0.0.1", "192.168.7.1"},
		{"", "192.168.7.1", "127.0.0.1", "192.168.7.1"},
		{"", "192.168.7.2", "", ""},
	} {
		l, a := chooseLocalTargets(tc.loop, netip.MustParseAddr(tc.proxy), lan)
		if l != tc.wantLoop || a != tc.wantLAN {
			t.Fatal(l, a, tc)
		}
	}
	l, a := chooseLocalTargets("127.0.0.1", netip.Addr{}, lan[:1])
	if l == "" || a != "192.168.7.1" {
		t.Fatal(l, a)
	}
}

func TestPreferredLANAddress(t *testing.T) {
	owned := netip.MustParseAddr("192.168.1.20")
	local := []lanAddress{{owned, "Ethernet"}, {netip.MustParseAddr("192.168.7.1"), "VMnet1"}}
	for _, tc := range []struct {
		loop                         string
		server                       netip.Addr
		preferred, wantLoop, wantLAN string
	}{
		{"127.0.0.1", netip.Addr{}, owned.String(), "127.0.0.1", owned.String()},
		{"", owned, "192.168.7.1", "127.0.0.1", "192.168.7.1"},
		{"127.0.0.1", netip.Addr{}, "192.168.1.40", "127.0.0.1", ""},
		{"", netip.MustParseAddr("192.168.1.40"), owned.String(), "", ""},
	} {
		l, a := selectedLocalTargets(tc.loop, tc.server, local, tc.preferred)
		if l != tc.wantLoop || a != tc.wantLAN {
			t.Fatal(tc, l, a)
		}
	}
}

func TestLocalProbeSkipReason(t *testing.T) {
	for _, tc := range []struct{ server, reason string }{
		{"proxy.example:1080", "无法确认"},
		{"8.8.8.8:1080", "私有 IPv4"},
		{"[2001:db8::1]:1080", "IPv6"},
	} {
		loop, lan, reason := localProbeTargets(tc.server, "")
		if loop != "" || lan != "" || !strings.Contains(reason, tc.reason) {
			t.Fatalf("%s: %q %q %q", tc.server, loop, lan, reason)
		}
	}
	loop, _, reason := localProbeTargets("localhost:1080", "")
	if loop == "" || reason != "" {
		t.Fatalf("localhost: %q %q", loop, reason)
	}
}

func TestExitConfirmationProgressAndLateWarning(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	updates := make(chan struct{}, 10)
	a := &App{exitChanged: func() { updates <- struct{}{} }}
	events := make(chan exitEvent)
	done := make(chan bool, 1)
	go func() { ok, err := a.confirmSurvey(ctx, "test", "server", false, events); done <- ok && err == nil }()
	const skip = "上游使用域名，无法确认它是否指向宿主机。"
	events <- exitEvent{localSkipReason: skip}
	events <- exitEvent{info: exitInfo{IP: "1.2.3.4", Source: "ip9.com.cn"}}
	<-updates
	p := a.PendingExitConfirmation()
	if p == nil || !p.Pending || p.IP != "1.2.3.4" || p.LocalSkipReason != skip || len(p.Observations) != 1 {
		t.Fatal(p)
	}
	a.AnswerExitConfirmation(p.ID, true)
	events <- exitEvent{info: exitInfo{IP: "8.8.8.8", Source: "ipinfo.io"}}
	<-updates
	p = a.PendingExitConfirmation()
	if !p.Mismatch || len(p.Observations) != 2 {
		t.Fatal(p)
	}
	close(events)
	<-updates
	p = a.PendingExitConfirmation()
	if p.Pending {
		t.Fatal("comparison not complete")
	}
	a.AnswerExitConfirmation(p.ID, true)
	if !<-done {
		t.Fatal("confirmed request failed")
	}
}
