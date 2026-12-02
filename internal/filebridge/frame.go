package filebridge

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"

	"guestgate/internal/filemanager"
)

// Ordinary IPC messages are JSON lines. File chunks use "@<length> " before
// the JSON line, followed by exactly that many bytes after its newline.
// Write the entire frame in one call so concurrent writes to an os.File
// cannot put a status message between the header and its body.
func WriteFrame(w io.Writer, prefix string, message any, body []byte, headerLimit int) error {
	if len(body) > filemanager.ChunkSize {
		return errors.New("文件数据块过大")
	}
	header, err := json.Marshal(message)
	if err != nil {
		return err
	}
	if len(header) > headerLimit {
		return errors.New("会话指令过长")
	}
	frame := make([]byte, 0, len(prefix)+len(header)+len(body)+10)
	frame = append(frame, prefix...)
	if len(body) != 0 {
		frame = append(frame, '@')
		frame = strconv.AppendInt(frame, int64(len(body)), 10)
		frame = append(frame, ' ')
	}
	frame = append(frame, header...)
	frame = append(frame, '\n')
	frame = append(frame, body...)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func ReadFrame(r *bufio.Reader, headerLimit int) (header, body []byte, err error) {
	// Includes room for the length prefix and LF. Accumulate in fragments so
	// a missing delimiter cannot force an unbounded allocation.
	for {
		part, err := r.ReadSlice('\n')
		if len(header)+len(part) > headerLimit+9 {
			return nil, nil, errors.New("会话指令过长")
		}
		header = append(header, part...)
		if err == nil {
			break
		}
		if err != bufio.ErrBufferFull {
			if err == io.EOF && len(header) != 0 {
				err = io.ErrUnexpectedEOF
			}
			return nil, nil, err
		}
	}
	header = header[:len(header)-1]
	size := 0
	if len(header) != 0 && header[0] == '@' {
		var length []byte
		var ok bool
		length, header, ok = bytes.Cut(header[1:], []byte(" "))
		if !ok || len(length) == 0 || len(length) > 6 || length[0] == '0' {
			return nil, nil, errors.New("文件数据块长度无效")
		}
		for _, digit := range length {
			if digit < '0' || digit > '9' {
				return nil, nil, errors.New("文件数据块长度无效")
			}
			size = size*10 + int(digit-'0')
		}
		if size > filemanager.ChunkSize {
			return nil, nil, errors.New("文件数据块过大")
		}
	}
	if len(header) > headerLimit {
		return nil, nil, errors.New("会话指令过长")
	}
	if size > 0 {
		body = make([]byte, size)
		if _, err := io.ReadFull(r, body); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, nil, err
		}
	}
	return header, body, nil
}

func (c *Command) isUpload(action string) bool {
	return c != nil && action == "file-manager" && c.Action == "request" && c.Request.Op == "write"
}

func (c *Command) UploadBody(action string) []byte {
	if c.isUpload(action) {
		return c.Request.Data
	}
	return nil
}

func (c *Command) SetUploadBody(action string, body []byte) error {
	if c.isUpload(action) != (len(body) > 0) {
		return errors.New("文件管理请求无效")
	}
	if len(body) > 0 {
		c.Request.Data = body
	}
	return nil
}

func (r *Result) DownloadBody() []byte {
	if r == nil {
		return nil
	}
	return r.Response.Data
}

func (r *Result) SetDownloadBody(body []byte) error {
	if len(body) == 0 {
		return nil
	}
	if r == nil {
		return errors.New("无效的文件管理应答")
	}
	r.Response.Data = body
	return nil
}
