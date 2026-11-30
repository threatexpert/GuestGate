package desktop

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	shuffle "math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"

	"guestgate/internal/settings"
	"guestgate/internal/upstream"
)

func surveyExits(ctx context.Context, up *upstream.Client, cfg settings.Settings, events chan<- exitEvent) {
	defer close(events)
	queryTimeout := time.Duration(cfg.QueryTimeout) * time.Second
	// http.Transport can keep a pending dial alive after a request ends. Give
	// the socket attempt the same limit and cancel it when the dialog closes.
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
		attempt, stop := context.WithTimeout(dialCtx, queryTimeout)
		defer stop()
		after := context.AfterFunc(ctx, stop)
		defer after()
		return up.DialContext(attempt, network, address)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: queryTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var workers sync.WaitGroup
	for _, group := range [][]string{cfg.CNSites, cfg.OtherSites} {
		sources := slices.Clone(group)
		shuffle.Shuffle(len(sources), func(i, j int) { sources[i], sources[j] = sources[j], sources[i] })
		workers.Go(func() {
			surveyGroup(ctx, sources, cfg.BatchSize, time.Duration(cfg.BatchDelay)*time.Second, func(ctx context.Context, src string) (exitInfo, error) { return readExit(ctx, client, src) }, events)
		})
	}
	send := func(e exitEvent) {
		select {
		case events <- e:
		case <-ctx.Done():
		}
	}
	loop, lan, skipReason := localProbeTargets(up.Server, cfg.LANAddress)
	if skipReason != "" {
		send(exitEvent{localSkipReason: skipReason})
	} else {
		localCtx, stop := context.WithTimeout(ctx, time.Duration(cfg.LocalTimeout)*time.Second)
		defer stop()
		workers.Go(func() { send(exitEvent{loop: probeLocalPort(localCtx, loop, up.DialContext)}) })
		if lan != "" {
			workers.Go(func() { send(exitEvent{lan: probeLocalPort(localCtx, lan, up.DialContext)}) })
		} else {
			reason := "宿主机没有可用的局域网 IPv4。"
			if cfg.LANAddress != "" {
				reason = "所选地址当前未分配给宿主机。"
			}
			send(exitEvent{lan: &LocalProbeResult{Address: cfg.LANAddress, State: "skipped", Detail: reason}})
		}
	}

	workers.Wait()
}

func surveyGroup(ctx context.Context, sources []string, batchSize int, delay time.Duration, query func(context.Context, string) (exitInfo, error), out chan<- exitEvent) {
	replies := make(chan exitEvent, len(sources))
	pending := 0
	launch := func() {
		for _, src := range sources[:min(batchSize, len(sources))] {
			pending++
			go func() { info, err := query(ctx, src); replies <- exitEvent{info: info, err: err} }()
		}
		sources = sources[min(batchSize, len(sources)):]
	}
	launch()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for pending > 0 || len(sources) > 0 {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			launch()
			if len(sources) > 0 {
				timer.Reset(delay)
			}
		case result := <-replies:
			pending--
			if result.err == nil {
				sources = nil
				timer.Stop()
			}
			select {
			case out <- result:
			case <-ctx.Done():
				return
			}
		}
	}
}

func loopbackHost(server string) string {
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		return ""
	}
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return "127.0.0.1"
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
		return ip.Unmap().String()
	}
	return ""
}

// Choose exactly one address assigned to an active local interface. No packets
// are sent to discover interfaces, and a remote LAN proxy is never a test target.
func localProbeTargets(server, preferred string) (loop, lan, skipReason string) {
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		return "", "", "无法从上游代理地址识别主机。"
	}
	loop = loopbackHost(server)
	configured, err := netip.ParseAddr(host)
	configured = configured.Unmap()
	if loop == "" {
		switch {
		case err != nil:
			return "", "", fmt.Sprintf("上游使用域名 %s，无法确认它是否指向宿主机。", host)
		case !configured.Is4():
			return "", "", "上游使用 IPv6 地址，本项仅检测回环地址和宿主机的局域网 IPv4 地址。"
		case !configured.IsPrivate():
			return "", "", fmt.Sprintf("上游地址 %s 不属于回环地址或私有 IPv4 地址范围。", host)
		}
	}
	loop, lan = selectedLocalTargets(loop, configured, localLANAddresses(), preferred)
	if loop == "" {
		return "", "", fmt.Sprintf("在宿主机已启用的局域网网卡上未找到上游地址 %s。", host)
	}
	return loop, lan, ""
}

func selectedLocalTargets(loop string, configured netip.Addr, candidates []lanAddress, preferred string) (string, string) {
	loop, auto := chooseLocalTargets(loop, configured, candidates)
	if loop == "" || preferred == "" {
		return loop, auto
	}
	for _, c := range candidates {
		if c.ip.String() == preferred {
			return loop, preferred
		}
	}
	return loop, ""
}

func localLANAddresses() []lanAddress {
	interfaces, _ := net.Interfaces()
	slices.SortFunc(interfaces, func(a, b net.Interface) int { return a.Index - b.Index })
	var candidates []lanAddress
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			prefix, err := netip.ParsePrefix(a.String())
			if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() {
				continue
			}
			candidates = append(candidates, lanAddress{prefix.Addr(), iface.Name})
		}
	}
	return candidates
}

type lanAddress struct {
	ip    netip.Addr
	iface string
}

func chooseLocalTargets(loop string, configured netip.Addr, candidates []lanAddress) (string, string) {
	var chosen string
	best := -1
	for _, c := range candidates {
		if configured == c.ip {
			return "127.0.0.1", c.ip.String()
		}
		score := 1
		name := strings.ToLower(c.iface)
		if strings.HasSuffix(name, "vmnet1") {
			// Workstation's shared host-only interface is a stable host address
			// for this test even when the guest uses a separate isolated VMnet.
			score = 2
		} else {
			for _, part := range []string{"vmnet", "vmware", "vnic", "vethernet", "bridge", "awdl", "utun", "vpn", "tunnel", "virtual", "gonc"} {
				if strings.Contains(name, part) {
					score = 0
					break
				}
			}
		}
		if score > best {
			chosen = c.ip.String()
			best = score
		}
	}
	if loop == "" {
		return "", ""
	}
	return loop, chosen
}

func probeLocalPort(ctx context.Context, host string, dial func(context.Context, string, string) (net.Conn, error)) *LocalProbeResult {
	if ctx.Err() != nil {
		return &LocalProbeResult{Address: host, State: "skipped", Detail: "测试在开始前已结束。"}
	}
	var config net.ListenConfig
	listener, err := config.Listen(ctx, "tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return &LocalProbeResult{Address: host, State: "skipped", Detail: "无法在宿主机上开启临时监听端口。"}
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	challenge, response := cryptorand.Text(), cryptorand.Text()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	go func() {
		for {
			peer, err := listener.Accept()
			if err != nil {
				return
			}
			stopPeer := context.AfterFunc(ctx, func() { peer.Close() })
			peer.SetDeadline(deadline)
			b := make([]byte, len(challenge))
			if _, err = io.ReadFull(peer, b); err == nil && string(b) == challenge {
				io.WriteString(peer, response)
				stopPeer()
				peer.Close()
				return
			}
			stopPeer()
			peer.Close()
		}
	}()
	conn, err := dial(ctx, "tcp", listener.Addr().String())
	if err == nil {
		defer conn.Close()
		stopRead := context.AfterFunc(ctx, func() { conn.Close() })
		defer stopRead()
		conn.SetDeadline(deadline)
		if _, err = io.WriteString(conn, challenge); err == nil {
			b := make([]byte, len(response))
			if _, err = io.ReadFull(conn, b); err == nil && string(b) == response {
				return &LocalProbeResult{Address: host, State: "risk"}
			}
		}
	}
	if ctx.Err() == context.Canceled {
		return &LocalProbeResult{Address: host, State: "skipped", Detail: "测试已取消。"}
	}
	return &LocalProbeResult{Address: host, State: "clear", Detail: "本次测试未验证到上游代理直连该端口。"}
}

func readExit(ctx context.Context, client *http.Client, source string) (exitInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return exitInfo{}, err
	}
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return exitInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return exitInfo{}, fmt.Errorf("%s：HTTP %d", req.URL.Host, resp.StatusCode)
	}
	var data struct {
		IP, Country, Region, City, CC, MyIP, Desc string
		Addr, Pro                                 string
		Data                                      struct{ IP, Country, Prov, City string }
		RegionName                                string `json:"region_name"`
		Success                                   *bool
	}
	const maxBody = 32 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return exitInfo{}, err
	}
	if len(body) > maxBody {
		return exitInfo{}, fmt.Errorf("%s：响应过长", req.URL.Host)
	}
	host := strings.TrimSuffix(strings.ToLower(req.URL.Hostname()), ".")
	if host == "whois.pconline.com.cn" {
		_, params, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		charset := strings.ToLower(params["charset"])
		if charset == "gbk" || charset == "gb2312" || charset == "gb18030" || !utf8.Valid(body) {
			body, err = simplifiedchinese.GB18030.NewDecoder().Bytes(body)
		}
		if err != nil || bytes.ContainsRune(body, utf8.RuneError) {
			return exitInfo{}, fmt.Errorf("%s：归属地响应编码无效", host)
		}
	}
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	if plain, err := netip.ParseAddr(strings.TrimSpace(string(body))); err == nil {
		data.IP = plain.String()
	} else if err = json.Unmarshal(body, &data); err != nil {
		return exitInfo{}, fmt.Errorf("%s：响应格式无效", req.URL.Host)
	}
	switch {
	case data.IP == "" && data.Data.IP != "":
		data.IP, data.Country, data.Region, data.City = data.Data.IP, data.Data.Country, data.Data.Prov, data.Data.City
	case data.IP == "" && data.MyIP != "":
		data.IP, data.Country = data.MyIP, strings.Join(slices.Compact(strings.Fields(data.Desc)), " · ")
	}
	ip, err := netip.ParseAddr(data.IP)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return exitInfo{}, fmt.Errorf("%s：未返回公网 IPv4 地址", req.URL.Host)
	}
	country := strings.TrimSpace(data.Country)
	if data.Success != nil && !*data.Success {
		return exitInfo{}, fmt.Errorf("%s：未查到归属地", req.URL.Host)
	}
	if host == "whois.pconline.com.cn" {
		location := strings.TrimSpace(data.Addr)
		if location == "" {
			parts := strings.Fields(strings.Join([]string{data.Pro, data.City, data.Region}, " "))
			location = strings.Join(slices.Compact(parts), " · ")
		}
		if location == "" {
			location = "归属地未知"
		}
		return exitInfo{ip.String(), location, host}, nil
	}
	if country == "" || strings.EqualFold(country, "unknown") || data.CC == "XX" {
		country = "归属地未知"
	}
	location := []string{country}
	if data.Region == "" {
		data.Region = data.RegionName
	}
	for _, part := range []string{data.Region, data.City} {
		if p := strings.TrimSpace(part); p != "" && p != location[len(location)-1] {
			location = append(location, p)
		}
	}
	return exitInfo{ip.String(), strings.Join(location, " · "), host}, nil
}
