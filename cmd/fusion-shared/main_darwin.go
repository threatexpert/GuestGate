package main

/*

#cgo LDFLAGS: -lpcap
#include <stdlib.h>
int gg_bridge_open(const char *,const unsigned char *,const unsigned char *);
int gg_vmnet_send(unsigned char *,size_t);
int gg_vmnet_available(unsigned char *);
int gg_vmnet_capture(int);
*/
import "C"
import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"
	"unsafe"
)

func ptr(b []byte) *C.uchar { return (*C.uchar)(unsafe.Pointer(&b[0])) }
func serve(conn *net.UnixConn, key string, guest net.HardwareAddr, dns netip.Addr) (result error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	authenticated := false
	err = raw.Control(func(fd uintptr) {
		peer, e := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		st, se := os.Stat("/dev/console")
		authenticated = e == nil && se == nil && peer.Uid != 0 && peer.Uid == st.Sys().(*syscall.Stat_t).Uid
	})
	if err != nil || !authenticated {
		return errors.New("无法确认登录用户")
	}
	if err = os.Mkdir(locks, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	st, err := os.Lstat(locks)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("网关锁目录无效")
	}
	guard, err := lock("vm-"+key, syscall.LOCK_NB)
	if err != nil {
		return errors.New("这台虚拟机已有活动会话")
	}
	defer guard.Close()
	_, prefix, err := network()
	if err != nil {
		return err
	}
	if !dns.Is4() || !dns.IsGlobalUnicast() || prefix.Contains(dns) {
		return errors.New("请选择 VMnet1 网段以外的 IPv4 DNS")
	}
	openBridge := func() (net.Interface, error) {
		nic, e := sharedBridge(prefix)
		if e != nil {
			return nic, e
		}
		name := C.CString(nic.Name)
		defer C.free(unsafe.Pointer(name))
		if C.gg_bridge_open(name, ptr(nic.HardwareAddr), ptr(guest)) != 0 {
			return nic, errors.New("无法打开 Fusion VMnet1 报文接口")
		}
		return nic, nil
	}
	if _, err = openBridge(); err != nil {
		return err
	}
	gw, cleanup, err := configure(key, guest.String(), dns, prefix, func(ip netip.Addr) (bool, error) {
		data := ip.AsSlice()
		r := C.gg_vmnet_available(ptr(data))
		if r < 0 {
			return false, errors.New("无法探测 VMnet1 网关地址")
		}
		return r == 1, nil
	})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, cleanup()) }()
	// Restarting Fusion DHCP can recreate an otherwise idle bridge.
	var nic net.Interface
	for i := 0; i < 25; i++ {
		nic, err = openBridge()
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	mac := nic.HardwareAddr
	// The capture thread writes frames on its own descriptor.
	f, err := conn.File()
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = fmt.Fprintf(conn, "LINK vmnet1 %s %s %s\n", mac, prefix, gw); err != nil {
		return err
	}
	if C.gg_vmnet_capture(C.int(f.Fd())) != 0 {
		return errors.New("无法读取 VMnet1 报文")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				conn.SetReadDeadline(time.Now())
				return
			case <-ticker.C:
				current, e := sharedBridge(prefix)
				if e != nil || current.Index != nic.Index || forwardingOff() != nil {
					conn.SetReadDeadline(time.Now())
					return
				}
			}
		}
	}()
	b := make([]byte, 1518)
	for {
		var n uint16
		if err = binary.Read(conn, binary.BigEndian, &n); err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		if int(n) > len(b) || n < 14 {
			return errors.New("无效以太网帧")
		}
		if _, err = io.ReadFull(conn, b[:n]); err != nil {
			return err
		}
		// Only send to the selected guest, from the VMnet1 bridge MAC.
		if string(b[:6]) != string(guest) || string(b[6:12]) != string(mac) {
			return errors.New("VMnet1 帧地址无效")
		}
		if C.gg_vmnet_send(ptr(b), C.size_t(n)) != 0 {
			return errors.New("VMnet1 写入失败")
		}
	}
}
func main() {
	if len(os.Args) != 5 || os.Geteuid() != 0 || !regexp.MustCompile("^[0-9a-f]{64}$").MatchString(os.Args[1]) {
		os.Exit(1)
	}
	guest, e := net.ParseMAC(os.Args[3])
	dns, e2 := netip.ParseAddr(os.Args[4])
	if e != nil || len(guest) != 6 || e2 != nil {
		os.Exit(1)
	}
	conn, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: os.Args[2], Net: "unix"})
	if e != nil {
		os.Exit(1)
	}
	if e = serve(conn, os.Args[1], guest, dns); e != nil {
		fmt.Fprintln(conn, "ERROR", e)
		fmt.Fprintln(os.Stderr, e)
		conn.Close()
		os.Exit(1)
	}
	conn.Close()
}
