// Package filemanager serves a user-authorized file browser over a VM's virtual gateway.
package filemanager

import (
	"bytes"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// File bodies in both directions are length-delimited raw bytes.
const ChunkSize = 512 * 1024
const maxFrame = 128 * 1024
const maxPage = 64

type Entry struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
}

// Path is relative to the directory selected by the guest user. No local
// destination path is part of the wire protocol.
type Request struct {
	Op       string `json:"op"`
	Path     string `json:"path,omitempty"`
	Transfer string `json:"transfer,omitempty"`
	Offset   int64  `json:"offset"`
	Size     int64  `json:"size"`
	Data     []byte `json:"-"`
	Cursor   string `json:"cursor,omitempty"`
}

type Response struct {
	Entries []Entry `json:"entries,omitempty"`
	Data    []byte  `json:"-"`
	Size    int64   `json:"size"`
	Cursor  string  `json:"cursor,omitempty"`
	EOF     bool    `json:"eof,omitempty"`
}

type wireRequest struct {
	ID       uint64 `json:"id"`
	Encoding string `json:"encoding,omitempty"`
	Request
}

type wireReply struct {
	ID       uint64 `json:"id"`
	Error    string `json:"error,omitempty"`
	Encoding string `json:"encoding,omitempty"`
	Response
}

func validName(name string) bool {
	return name != "" && len(name) <= 1024 && name != "." && name != ".." &&
		!strings.ContainsAny(name, "/\\:") && strings.IndexFunc(name, unicode.IsControl) < 0
}

func validPath(path string) bool {
	if len(path) > 4096 {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if !validName(part) {
			return false
		}
	}
	return true
}

func validTransfer(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (r Request) valid() bool {
	if r.Size < 0 || r.Offset < 0 || len(r.Cursor) > 2048 {
		return false
	}
	if r.Path != "" && !validPath(r.Path) {
		return false
	}
	switch r.Op {
	case "list":
		return r.Transfer == "" && len(r.Data) == 0
	case "delete":
		return r.Path != "" && len(r.Data) == 0 && r.Transfer == ""
	case "readOpen", "writeOpen":
		return r.Path != "" && validTransfer(r.Transfer) && len(r.Data) == 0
	case "read":
		return validTransfer(r.Transfer) && r.Size > 0 && r.Size <= ChunkSize && len(r.Data) == 0 && r.Path == ""
	case "write":
		return validTransfer(r.Transfer) && len(r.Data) > 0 && len(r.Data) <= ChunkSize && r.Path == ""
	case "finish", "abort":
		return validTransfer(r.Transfer) && len(r.Data) == 0 && r.Path == ""
	}
	return false
}

func checkedResponse(req Request, msg wireReply) (Response, error) {
	if msg.Error != "" {
		if len(msg.Error) > 2048 {
			return Response{}, errors.New("虚拟机返回的错误信息过长")
		}
		return Response{}, errors.New(msg.Error)
	}
	switch req.Op {
	case "list":
		if len(msg.Entries) > maxPage || len(msg.Cursor) > 2048 {
			break
		}
		for _, e := range msg.Entries {
			if !validName(e.Name) || e.Size < 0 {
				return Response{}, errors.New("虚拟机返回的文件条目无效")
			}
			switch e.Kind {
			case "file", "dir", "link", "other":
			default:
				return Response{}, errors.New("未知的虚拟机文件类型")
			}
		}
		return Response{Entries: msg.Entries, Cursor: msg.Cursor}, nil
	case "readOpen":
		if msg.Size >= 0 {
			return Response{Size: msg.Size}, nil
		}
	case "read":
		if msg.Encoding == "raw" && int64(len(msg.Data)) == msg.Size && msg.Size <= req.Size && (msg.Size > 0 || msg.EOF) {
			return Response{Data: msg.Data, EOF: msg.EOF}, nil
		}
	default:
		// In particular, there is no file data in a mutation acknowledgement.
		if len(msg.Data) == 0 {
			return Response{}, nil
		}
	}
	return Response{}, errors.New("虚拟机返回的文件操作结果无效")
}

func validFrame(line []byte) bool {
	return utf8.Valid(line) && len(bytes.TrimSpace(line)) != 0
}
