package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const prefs = "/Library/Preferences/VMware Fusion"
const conf = prefs + "/vmnet1/dhcpd.conf"
const lease = "/var/db/vmware/vmnet-dhcpd-vmnet1.leases"
const pidFile = "/var/run/vmnet-dhcpd-vmnet1.pid"
const daemon = "/Library/Application Support/VMware/VMware Fusion/Services/Contents/Library/vmnet-dhcpd"
const locks = "/Library/Application Support/GuestGate-Fusion"

func lock(name string, flags int) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(locks, name), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|flags); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func forwardingOff() error {
	for _, key := range []string{"net.inet.ip.forwarding", "net.inet6.ip6.forwarding"} {
		out, err := exec.Command("/usr/sbin/sysctl", "-n", key).Output()
		if err != nil || strings.TrimSpace(string(out)) != "0" {
			return fmt.Errorf("宿主机已启用 IP 转发或无法检查 %s，请使用严格隔离模式", key)
		}
	}
	return nil
}
func network() (string, netip.Prefix, error) {
	b, err := os.ReadFile(prefs + "/networking")
	if err != nil {
		return "", netip.Prefix{}, err
	}
	m := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		v := strings.Fields(line)
		if len(v) == 3 && v[0] == "answer" {
			m[v[1]] = v[2]
		}
	}
	mask := net.ParseIP(m["VNET_1_HOSTONLY_NETMASK"]).To4()
	bits, n := net.IPMask(mask).Size()
	ip, err := netip.ParseAddr(m["VNET_1_HOSTONLY_SUBNET"])
	uuid := m["VNET_1_HOSTONLY_UUID"]
	if err != nil || !ip.Is4() || n != 32 || bits < 16 || bits > 29 || uuid == "" || m["VNET_1_DHCP"] != "yes" || m["VNET_1_VIRTUAL_ADAPTER"] != "yes" || m["VNET_1_NAT"] == "yes" || m["VNET_1_INTERFACE"] != "" {
		return "", netip.Prefix{}, errors.New("Fusion VMnet1 必须是启用宿主机适配器和 DHCP 的仅主机网络")
	}
	for k, v := range m {
		if k != "VNET_1_HOSTONLY_UUID" && strings.HasSuffix(k, "_HOSTONLY_UUID") && strings.EqualFold(uuid, v) {
			return "", netip.Prefix{}, errors.New("VMnet1 与其他 Fusion 网络使用了相同的 UUID")
		}
	}
	return uuid, netip.PrefixFrom(ip, bits).Masked(), forwardingOff()
}
func replaceFile(b []byte) error {
	info, err := os.Lstat(conf)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("VMnet1 DHCP 配置的所有者或文件类型异常")
	}
	f, err := os.CreateTemp(filepath.Dir(conf), ".guestgate-dhcp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Chmod(info.Mode().Perm())
	}
	if err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	return os.Rename(f.Name(), conf)
}
func dhcpPID() (int, error) {
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return 0, errors.New("VMnet1 DHCP 进程号无效")
	}
	out, err := exec.Command("/bin/ps", "-ww", "-p", strconv.Itoa(pid), "-o", "uid=,command=").Output()
	cmd := strings.TrimSpace(string(out))
	if err != nil || !strings.HasPrefix(cmd, "0 ") || !strings.Contains(cmd, daemon+" ") || !strings.Contains(cmd, "-cf "+conf+" ") || !strings.HasSuffix(cmd, "-pf "+pidFile+" vmnet1") {
		return 0, errors.New("无法确认 VMnet1 DHCP 服务的进程身份")
	}
	return pid, nil
}
func startDHCP() error {
	cmd := exec.Command(daemon, "-cf", conf, "-lf", lease, "-pf", pidFile, "vmnet1")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("VMnet1 DHCP 启动失败: %w", err)
	}
	for i := 0; i < 30; i++ {
		if _, err := dhcpPID(); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("未确认 VMnet1 DHCP 已启动")
}
func applyDHCP(old, new []byte) error {
	if bytes.Equal(old, new) {
		return nil
	}
	current, err := os.ReadFile(conf)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, old) {
		return errors.New("VMnet1 DHCP 配置在准备期间已改变，请重试")
	}
	pid, err := dhcpPID()
	if err != nil {
		return err
	}
	if err = replaceFile(new); err != nil {
		return err
	}
	if err = syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return errors.Join(err, replaceFile(old))
	}
	for i := 0; i < 40; i++ {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if syscall.Kill(pid, 0) != syscall.ESRCH {
		return errors.Join(errors.New("VMnet1 DHCP 未停止"), replaceFile(old))
	}
	if err = startDHCP(); err != nil {
		if rollback := replaceFile(old); rollback != nil {
			return errors.Join(err, rollback)
		}
		return errors.Join(err, startDHCP())
	}
	return nil
}

var ranges = regexp.MustCompile(`(?im)^\s*range\s+(?:dynamic-bootp\s+)?([0-9.]+)\s+([0-9.]+)\s*;`)
var rangeKeyword = regexp.MustCompile(`(?m)^\s*range\b`)
var addresses = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)

func configure(key, mac string, dns netip.Addr, p netip.Prefix, available func(netip.Addr) (bool, error)) (netip.Addr, func() error, error) {
	guard, err := lock("vmnet1-dhcp", 0)
	if err != nil {
		return netip.Addr{}, nil, err
	}
	defer guard.Close()
	old, err := os.ReadFile(conf)
	if err != nil {
		return netip.Addr{}, nil, err
	}
	// Every session owns exactly its marked declaration. Never replace another host's block.
	begin := "\n# GuestGate " + key + " begin\n"
	end := "# GuestGate " + key + " end\n"
	strip := func(raw string) (string, error) {
		a := strings.Index(raw, begin)
		if a < 0 {
			return raw, nil
		}
		b := strings.Index(raw[a+len(begin):], end)
		if b < 0 {
			return "", errors.New("VMnet1 DHCP 中 GuestGate 配置不完整")
		}
		return raw[:a] + raw[a+len(begin)+b+len(end):], nil
	}
	base, err := strip(string(old))
	if err != nil {
		return netip.Addr{}, nil, err
	}
	if strings.Contains(strings.ToLower(base), strings.ToLower(mac)) || regexp.MustCompile(`(?m)^\s*(include|shared-network)\s`).MatchString(base) {
		return netip.Addr{}, nil, errors.New("VMnet1 已有该 MAC 的自定义配置或使用外部 DHCP 配置")
	}
	used := map[string]bool{}
	for _, v := range addresses.FindAllString(base, -1) {
		used[v] = true
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}, nil, err
	}
	for _, a := range local {
		if ip, _, e := net.ParseCIDR(a.String()); e == nil {
			used[ip.String()] = true
		}
	}
	parsed := regexp.MustCompile(`(?m)#.*$`).ReplaceAllString(base, "")
	pools := ranges.FindAllStringSubmatch(parsed, -1)
	if len(pools) == 0 || len(pools) != len(rangeKeyword.FindAllString(parsed, -1)) {
		return netip.Addr{}, nil, errors.New("无法确认 VMnet1 DHCP 地址池范围")
	}
	var blocks [][2]netip.Addr
	for _, r := range pools {
		lo, e := netip.ParseAddr(r[1])
		hi, e2 := netip.ParseAddr(r[2])
		if e != nil || e2 != nil || !p.Contains(lo) || !p.Contains(hi) || hi.Less(lo) {
			return netip.Addr{}, nil, errors.New("VMnet1 的 DHCP 地址池与子网不匹配")
		}
		blocks = append(blocks, [2]netip.Addr{lo, hi})
	}
	var gw netip.Addr
	for ip := p.Addr().Next().Next(); p.Contains(ip.Next()); ip = ip.Next() {
		occupied := used[ip.String()]
		for _, r := range blocks {
			if !ip.Less(r[0]) && !r[1].Less(ip) {
				occupied = true
			}
		}
		if occupied {
			continue
		}
		ok, e := available(ip)
		if e != nil {
			return netip.Addr{}, nil, e
		}
		if ok {
			gw = ip
			break
		}
	}
	if !gw.IsValid() {
		return gw, nil, errors.New("VMnet1 没有可用的网关地址")
	}
	block := fmt.Sprintf("%shost guestgate-%s {\n hardware ethernet %s;\n option routers %s;\n option domain-name-servers %s;\n}\n%s", begin, key, mac, gw, dns, end)
	if err := applyDHCP(old, []byte(base+block)); err != nil {
		return gw, nil, err
	}
	cleanup := func() error {
		lockFile, e := lock("vmnet1-dhcp", 0)
		if e != nil {
			return e
		}
		defer lockFile.Close()
		b, e := os.ReadFile(conf)
		if e != nil {
			return e
		}
		if !bytes.Contains(b, []byte(block)) {
			return errors.New("VMnet1 DHCP 配置已被其他程序修改，请核对 GuestGate 的地址保留项")
		}
		return applyDHCP(b, bytes.Replace(b, []byte(block), nil, 1))
	}
	return gw, cleanup, nil
}

// Fusion may renumber bridge interfaces. Resolve VMnet1 by its configured subnet
// and require a bridge composed solely of Apple's virtual machine ports.
func sharedBridge(prefix netip.Prefix) (net.Interface, error) {
	var found net.Interface
	nics, err := net.Interfaces()
	if err != nil {
		return found, err
	}
	for _, nic := range nics {
		if !strings.HasPrefix(nic.Name, "bridge") || len(nic.HardwareAddr) != 6 || nic.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := nic.Addrs()
		if err != nil {
			return found, err
		}
		matches := false
		for _, a := range addrs {
			p, e := netip.ParsePrefix(a.String())
			if e == nil && p.Masked() == prefix {
				matches = true
			}
		}
		if !matches {
			continue
		}
		out, e := exec.Command("/sbin/ifconfig", nic.Name).Output()
		if e != nil {
			return found, e
		}
		members := 0
		for _, line := range strings.Split(string(out), "\n") {
			v := strings.Fields(line)
			if len(v) > 1 && v[0] == "member:" {
				if !strings.HasPrefix(v[1], "vmenet") || strings.TrimLeft(strings.TrimPrefix(v[1], "vmenet"), "0123456789") != "" || v[1] == "vmenet" {
					return found, errors.New("VMnet1 含有外部网络接口")
				}
				members++
			}
		}
		if members == 0 || found.Name != "" {
			return found, errors.New("无法唯一确认 VMnet1 的宿主机网桥")
		}
		found = nic
	}
	if found.Name == "" {
		return found, errors.New("未找到 Fusion VMnet1 宿主机网桥")
	}
	return found, nil
}
