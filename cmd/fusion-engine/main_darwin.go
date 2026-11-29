package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"guestgate/internal/fusion"
)

// Darwin netstat abbreviates network destinations, for example 10/8 and
// 172.16. Ignore the default and VPN default halves when choosing a guest LAN.
func occupiedRoutes() ([]netip.Prefix, error) {
	out, err := exec.Command("/usr/sbin/netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return nil, err
	}
	var routes []netip.Prefix
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		addr, bits, hasBits := strings.Cut(fields[0], "/")
		parts := strings.Split(addr, ".")
		if len(parts) > 4 || addr == "" || addr[0] < '0' || addr[0] > '9' {
			continue
		}
		n := len(parts) * 8
		if hasBits {
			n, err = strconv.Atoi(bits)
			if err != nil {
				continue
			}
		}
		if n <= 1 || n > 32 {
			continue
		}
		for len(parts) < 4 {
			parts = append(parts, "0")
		}
		ip, e := netip.ParseAddr(strings.Join(parts, "."))
		if e != nil {
			continue
		}
		routes = append(routes, netip.PrefixFrom(ip, n).Masked())
	}
	return routes, nil
}

func run() error {
	if os.Geteuid() == 0 {
		return errors.New("转发进程必须由桌面用户运行")
	}
	fd, err := unix.Dup(1)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "private-link")
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return err
	}
	defer conn.Close()
	// Library loggers may use stdout. Reserve the original socket exclusively
	// for framed Ethernet, including on library error paths.
	if err = unix.Dup2(2, 1); err != nil {
		return err
	}
	r := bufio.NewReaderSize(os.Stdin, 16384)
	line, err := r.ReadSlice('\n')
	if err != nil {
		return errors.New("未收到会话配置")
	}
	var cfg fusion.Config
	if err = json.Unmarshal(line, &cfg); err != nil {
		return errors.New("会话配置无效")
	}
	ctx, done := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer done()
	commands := make(chan fusion.Command)
	go func() {
		defer done()
		dec := json.NewDecoder(r)
		for {
			var c fusion.Command
			if dec.Decode(&c) != nil {
				return
			}
			select {
			case commands <- c:
			case <-ctx.Done():
				return
			}
		}
	}()
	routes, err := occupiedRoutes()
	if err != nil {
		return err
	}
	err = fusion.Run(ctx, cfg, conn, routes, func(s string) { fmt.Fprintln(os.Stderr, s) }, commands, func(e fusion.LiveEvent) { b, _ := json.Marshal(e); fmt.Fprintln(os.Stderr, "LIVE", string(b)) })
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR", err)
		os.Exit(1)
	}
}
