package capture

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"net/rpc"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"
)

// Export returns the public root. A network session can also request a signed
// leaf for its own public key. Both private keys stay in their original process.
type PublicCertificateService struct{}
type MachineCertificate struct {
	PublicCertificateService
	mu sync.Mutex
	ca *authority
}

func (m *MachineCertificate) current() (*authority, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ca == nil {
		var err error
		m.ca, err = loadAuthority()
		if err != nil {
			return nil, err
		}
	}
	return m.ca, nil
}

type LeafRequest struct {
	Name, CRL string
	PublicKey []byte
}

type PublicCertificate struct {
	DER          []byte
	NeedsUpgrade bool
}

func (PublicCertificateService) Public(approve bool, out *PublicCertificate) error {
	dir, err := hostCADirectory()
	if err != nil {
		return err
	}
	ca, err := readOrCreateCA(dir, approve)
	if errors.Is(err, errLegacyCA) {
		out.NeedsUpgrade = true
		return nil
	}
	if err != nil {
		return err
	}
	out.DER = ca.cert.Raw
	return publishPublicCA(out.DER)
}
func (m *MachineCertificate) Leaf(req LeafRequest, der *[]byte) error {
	key, err := x509.ParsePKIXPublicKey(req.PublicKey)
	if err != nil {
		return err
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return errors.New("无效的 TLS 叶证书公钥")
	}
	ca, err := m.current()
	if err != nil {
		return err
	}
	*der, err = ca.signLeaf(req.Name, req.CRL, ec)
	return err
}
func (m *MachineCertificate) CRL(_ bool, der *[]byte) error {
	ca, err := m.current()
	if err != nil {
		return err
	}
	*der, err = ca.revocationList(time.Now())
	return err
}
func StartWithSystem(vm, root string, client *rpc.Client) (*Recorder, error) {
	if client == nil {
		return Start(vm, root)
	}
	var pub PublicCertificate
	if err := client.Call("Certificate.Public", false, &pub); err != nil {
		return nil, err
	}
	if pub.NeedsUpgrade {
		return nil, errLegacyCA
	}
	cert, err := x509.ParseCertificate(pub.DER)
	if err != nil {
		return nil, err
	}
	l, err := loadLibrary()
	if err != nil {
		return nil, err
	}
	return l.startVM(vm, root, &authority{cert: cert, system: client})
}

// Store the public copy in a machine-owned registry key. Unlike ProgramData,
// ordinary users cannot pre-create a child here with a substitute certificate.
const publicRegistryKey = `SOFTWARE\GuestGate\Certificate`

func CachedPublicCA() []byte {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, publicRegistryKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil
	}
	defer key.Close()
	der, _, err := key.GetBinaryValue("PublicDER")
	if err != nil {
		return nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || !cert.IsCA || time.Now().After(cert.NotAfter) {
		return nil
	}
	return der
}
func publishPublicCA(der []byte) error {
	if bytes.Equal(CachedPublicCA(), der) {
		return nil
	}
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, publicRegistryKey, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetBinaryValue("PublicDER", der)
}
