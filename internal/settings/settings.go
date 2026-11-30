// Package settings stores application-wide preferences for the current desktop user.
package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const DefaultDNS = "8.8.8.8"
const pacificIP = "https://whois.pconline.com.cn/ipJson.jsp?json=true"
const siteListVersion = 2

type Settings struct {
	Language     string   `json:"language"`
	DNS          string   `json:"dns"`
	CNSites      []string `json:"cnSites"`
	OtherSites   []string `json:"otherSites"`
	BatchSize    int      `json:"batchSize"`
	BatchDelay   int      `json:"batchDelay"`
	QueryTimeout int      `json:"queryTimeout"`
	LocalTimeout int      `json:"localTimeout"`
	LANAddress   string   `json:"lanAddress"`
}

func Defaults() Settings {
	return Settings{
		Language:     "system",
		DNS:          DefaultDNS,
		CNSites:      []string{pacificIP, "https://ip.ustc.edu.cn/myip.php"},
		OtherSites:   []string{"https://ipwho.is/", "https://ifconfig.co/json", "https://ipinfo.io/json"},
		BatchSize:    2,
		BatchDelay:   5,
		QueryTimeout: 7,
		LocalTimeout: 3,
	}
}

func Path() (string, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "GuestGate", "settings.json"), nil
}

func dnsAddress(raw string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return netip.Addr{}, errors.New("请输入有效的 IPv4 DNS 地址")
	}
	return ip, nil
}

func (s Settings) validate() error {
	if s.Language != "system" && s.Language != "zh" && s.Language != "en" {
		return errors.New("请选择有效的界面语言")
	}
	if _, err := dnsAddress(s.DNS); err != nil {
		return err
	}
	if s.LANAddress != "" {
		ip, err := netip.ParseAddr(s.LANAddress)
		if err != nil || !ip.Is4() || !ip.IsPrivate() {
			return errors.New("本机回连地址需要使用局域网 IPv4")
		}
	}
	if s.BatchSize < 1 || s.BatchSize > 2 {
		return errors.New("每批每组可查询 1 至 2 个站点")
	}
	if s.BatchDelay < 1 || s.BatchDelay > 30 {
		return errors.New("补发等待时间应为 1 至 30 秒")
	}
	if s.QueryTimeout < 1 || s.QueryTimeout > 60 {
		return errors.New("单站超时应为 1 至 60 秒")
	}
	if s.LocalTimeout < 1 || s.LocalTimeout > 3 {
		return errors.New("本机回连时限应为 1 至 3 秒")
	}
	for i, sites := range [][]string{s.CNSites, s.OtherSites} {
		group := []string{".cn", "非 .cn"}[i]
		if len(sites) == 0 {
			return fmt.Errorf("%s 组至少需要一个查询地址", group)
		}
		seen := map[string]bool{}
		for n, site := range sites {
			u, err := url.Parse(site)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
				return fmt.Errorf("%s 组第 %d 行需要填写 HTTPS 接口地址", group, n+1)
			}
			hostname := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
			if strings.HasSuffix(hostname, ".cn") != (i == 0) {
				return fmt.Errorf("%s 组第 %d 行的域名后缀与分组不符", group, n+1)
			}
			if seen[site] {
				return fmt.Errorf("%s 组第 %d 行地址重复", group, n+1)
			}
			seen[site] = true
		}
	}
	return nil
}

type savedSettings struct {
	Settings
	SiteListVersion int `json:"siteListVersion"`
}

func Load() (Settings, error) {
	path, err := Path()
	if err != nil {
		return Settings{}, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Defaults(), nil
	}
	s := savedSettings{Settings: Defaults()}
	if err == nil && bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		err = errors.New("设置文件需要 JSON 对象")
	}
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err == nil && s.SiteListVersion == 0 && len(s.OtherSites) > 0 {
		s.OtherSites = slices.DeleteFunc(s.OtherSites, func(site string) bool {
			u, err := url.Parse(site)
			return err == nil && strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), "api.myip.com")
		})
		if len(s.OtherSites) == 0 {
			s.OtherSites = Defaults().OtherSites
		}
	}
	if err == nil && s.SiteListVersion < 2 {
		const oldDefault = "https://ip9.com.cn/get"
		if slices.Contains(s.CNSites, pacificIP) {
			s.CNSites = slices.DeleteFunc(s.CNSites, func(site string) bool { return site == oldDefault })
		} else if i := slices.Index(s.CNSites, oldDefault); i >= 0 {
			s.CNSites[i] = pacificIP
		}
	}
	if err == nil {
		err = s.validate()
	}
	if err != nil {
		return Settings{}, fmt.Errorf("读取全局设置失败（%s）：%w", path, err)
	}
	return s.Settings, nil
}

func Save(s Settings) error {
	if err := s.validate(); err != nil {
		return err
	}
	path, err := Path()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(savedSettings{Settings: s, SiteListVersion: siteListVersion}, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".settings-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(data, '\n')); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
