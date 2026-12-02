package filemanager

import (
	"crypto/sha256"
	"errors"
)

// ActivateExport replaces the invitation credential after the native file
// chooser has successfully published a new script on the host.
func (m *Manager) ActivateExport(digest [sha256.Size]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.address.IsValid() || m.selected != nil {
		return errors.New("文件连接邀请已结束")
	}
	if m.downloading != nil {
		return errors.New("脚本正在下载，请稍后重试")
	}
	if digest == ([sha256.Size]byte{}) {
		return errors.New("文件连接凭据无效")
	}
	m.credential = digest
	return nil
}
