package appproxy

import (
	"crypto/x509"
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
	tag "golang.org/x/crypto/cryptobyte/asn1"
)

// AIA can return a DER certs-only CMS SignedData container (RFC 5280).
// Do not accept arbitrary PKCS#7 content, signers or embedded payloads.
func certsOnly(data []byte) bool {
	in := cryptobyte.String(data)
	var outer, explicit, signed, digests, content, certs, signers cryptobyte.String
	var oid asn1.ObjectIdentifier
	var version int
	context0 := tag.Tag(0).ContextSpecific().Constructed()
	if !in.ReadASN1(&outer, tag.SEQUENCE) || !in.Empty() ||
		!outer.ReadASN1ObjectIdentifier(&oid) || !oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}) ||
		!outer.ReadASN1(&explicit, context0) || !outer.Empty() ||
		!explicit.ReadASN1(&signed, tag.SEQUENCE) || !explicit.Empty() ||
		!signed.ReadASN1Integer(&version) || version != 1 ||
		!signed.ReadASN1(&digests, tag.SET) || !digests.Empty() ||
		!signed.ReadASN1(&content, tag.SEQUENCE) || !content.ReadASN1ObjectIdentifier(&oid) ||
		!oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}) || !content.Empty() ||
		!signed.ReadASN1(&certs, context0) || certs.Empty() ||
		!signed.ReadASN1(&signers, tag.SET) || !signers.Empty() || !signed.Empty() {
		return false
	}
	chain, err := x509.ParseCertificates(certs)
	if err != nil || len(chain) == 0 {
		return false
	}
	for _, ca := range chain {
		if !ca.IsCA {
			return false
		}
	}
	return true
}
