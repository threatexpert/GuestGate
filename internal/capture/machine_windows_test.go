package capture

import (
	"crypto/ecdsa"
	"crypto/x509"
	"net"
	"net/rpc"
	"testing"
	"time"
)

func TestRecordingThroughMachineCertificateHelper(t *testing.T) {
	ca, err := loadAuthorityFrom(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := rpc.NewServer()
	if err = server.RegisterName("Certificate", &MachineCertificate{ca: ca}); err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	go server.ServeConn(a)
	client := rpc.NewClient(b)
	defer client.Close()
	local := authority{cert: ca.cert, system: client}
	leaf, err := local.leaf("test.invalid", "http://192.168.7.2/pki/test.crl")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err = cert.CheckSignatureFrom(ca.cert); err != nil {
		t.Fatal(err)
	}
	if err = cert.VerifyHostname("test.invalid"); err != nil {
		t.Fatal(err)
	}
	key := leaf.PrivateKey.(*ecdsa.PrivateKey)
	if !key.PublicKey.Equal(cert.PublicKey) || local.key != nil {
		t.Fatal("incorrect key boundary")
	}
	der, err := local.revocationList(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if err = list.CheckSignatureFrom(ca.cert); err != nil {
		t.Fatal(err)
	}
}
