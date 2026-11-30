// Package elevation starts GuestGate's short-lived Windows machine helper.
// The desktop owns two anonymous pipes. Only the elevated process duplicates
// their child ends; no privileged process handle is granted to the desktop.
package elevation

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type pipes struct {
	reader, writer *os.File
}

func (p pipes) Read(b []byte) (int, error)  { return p.reader.Read(b) }
func (p pipes) Write(b []byte) (int, error) { return p.writer.Write(b) }
func (p pipes) Close() error                { return errors.Join(p.writer.Close(), p.reader.Close()) }

type shellExecuteInfo struct {
	Size, Mask                        uint32
	Window                            uintptr
	Verb, File, Parameters, Directory *uint16
	Show                              int32
	Instance, IDList                  uintptr
	Class                             *uint16
	ClassKey                          uintptr
	HotKey                            uint32
	Icon                              uintptr
	Process                           windows.Handle
}

var shellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

var handoff sync.Mutex

// An administrator supplying separate credentials in UAC may not be in the
// caller's default process DACL. Allow only administrators to duplicate handles
// from this ordinary process during the handshake, then restore the original ACL.
func allowAdminHandoff() (func() error, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("当前进程已经具有管理员权限")
	}
	proc := windows.CurrentProcess()
	sd, err := windows.GetSecurityInfo(proc, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	original, _, err := sd.DACL()
	if err != nil {
		return nil, err
	}
	if original == nil {
		return func() error { return nil }, nil
	}
	sid, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.PROCESS_DUP_HANDLE | windows.PROCESS_QUERY_LIMITED_INFORMATION, AccessMode: windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_GROUP, TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, original)
	if err != nil {
		return nil, err
	}
	set := func(acl *windows.ACL) error {
		return windows.SetSecurityInfo(proc, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
	}
	if err = set(acl); err != nil {
		return nil, err
	}
	return func() error { return set(original) }, nil
}

func Start(purpose string) (stream io.ReadWriteCloser, result error) {
	if purpose != "network" && purpose != "public-ca" {
		return nil, errors.New("未知授权用途")
	}
	handoff.Lock()
	defer handoff.Unlock()
	restore, err := allowAdminHandoff()
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := restore(); err != nil {
			if stream != nil {
				stream.Close()
				stream = nil
			}
			result = errors.Join(result, fmt.Errorf("恢复进程访问权限：%w", err))
		}
	}()
	childIn, send, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer childIn.Close()
	receive, childOut, err := os.Pipe()
	if err != nil {
		send.Close()
		return nil, err
	}
	defer childOut.Close()
	channel := pipes{receive, send}
	connected := false
	defer func() {
		if !connected {
			childOut.Close()
			childIn.Close()
			channel.Close()
		}
	}()
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	path, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	args, _ := windows.UTF16PtrFromString(fmt.Sprintf("--machine %s %d %d %d", purpose, os.Getpid(), childIn.Fd(), childOut.Fd()))
	info := shellExecuteInfo{Mask: 0x40 | 0x100 | 0x400, Verb: verb, File: path, Parameters: args, Show: windows.SW_HIDE}
	info.Size = uint32(unsafe.Sizeof(info))
	r, _, e := shellExecuteEx.Call(uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(info)
	if r == 0 {
		if errors.Is(e, windows.ERROR_CANCELLED) {
			return nil, errors.New("已取消 Windows 授权，未更改虚拟机网络")
		}
		return nil, fmt.Errorf("请求 Windows 授权失败：%w", e)
	}
	defer windows.CloseHandle(info.Process)
	// Keep the original child ends open until duplication is acknowledged, but
	// also notice a helper that exits before writing its acknowledgement.
	ready := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := io.ReadFull(receive, b[:])
		if err == nil && b[0] != 1 {
			err = errors.New("后台进程握手失败")
		}
		ready <- err
	}()
	deadline := time.NewTimer(12 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(80 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err = <-ready:
			if err != nil {
				return nil, err
			}
			connected = true
			return channel, nil
		case <-deadline.C:
			return nil, errors.New("等待授权后台进程连接超时")
		case <-tick.C:
			if status, _ := windows.WaitForSingleObject(info.Process, 0); status == windows.WAIT_OBJECT_0 {
				return nil, errors.New("授权后台进程已退出")
			}
		}
	}
}

func Accept(args []string) (io.ReadWriteCloser, windows.Handle, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, 0, errors.New("后台尚未获得管理员权限")
	}
	return openCallerPipes(args)
}
func openCallerPipes(args []string) (io.ReadWriteCloser, windows.Handle, error) {
	if len(args) != 3 {
		return nil, 0, errors.New("无效的授权会话")
	}
	pid, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil {
		return nil, 0, err
	}
	parent, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return nil, 0, err
	}
	success := false
	defer func() {
		if !success {
			windows.CloseHandle(parent)
		}
	}()
	var image [32768]uint16
	size := uint32(len(image))
	if err = windows.QueryFullProcessImageName(parent, 0, &image[0], &size); err != nil {
		return nil, 0, err
	}
	own, err := os.Executable()
	if err != nil {
		return nil, 0, err
	}
	me, err := os.Stat(own)
	if err != nil {
		return nil, 0, err
	}
	peer, err := os.Stat(windows.UTF16ToString(image[:size]))
	if err != nil || !os.SameFile(me, peer) {
		return nil, 0, errors.New("请求进程不是当前 GuestGate")
	}
	var session, other uint32
	if windows.ProcessIdToSessionId(uint32(pid), &session) != nil || windows.ProcessIdToSessionId(uint32(os.Getpid()), &other) != nil || session != other {
		return nil, 0, errors.New("Windows 登录会话不匹配")
	}
	files := make([]*os.File, 0, 2)
	defer func() {
		if !success {
			for _, f := range files {
				f.Close()
			}
		}
	}()
	for _, arg := range args[1:] {
		n, err := strconv.ParseUint(strings.TrimSpace(arg), 10, 64)
		if err != nil {
			return nil, 0, err
		}
		var h windows.Handle
		if err = windows.DuplicateHandle(parent, windows.Handle(n), windows.CurrentProcess(), &h, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
			return nil, 0, err
		}
		f := os.NewFile(uintptr(h), "GuestGate IPC")
		files = append(files, f)
		if kind, err := windows.GetFileType(h); err != nil || kind != windows.FILE_TYPE_PIPE {
			return nil, 0, errors.New("无效的进程通信管道")
		}
	}
	p := pipes{files[0], files[1]}
	if _, err = p.Write([]byte{1}); err != nil {
		return nil, 0, err
	}
	success = true
	return p, parent, nil
}
