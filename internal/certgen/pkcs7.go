package certgen

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"fmt"

	"github.com/thexsa/peep/internal/analyzer"
)

var (
	oidPKCS7Data       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidPKCS7SignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

type pkcs7ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"optional,tag:0"`
}

type pkcs7SignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      asn1.RawValue
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      asn1.RawValue `asn1:"optional"`
}

// ParsePKCS7Certificates extracts all X.509 certificates from a PKCS#7 / CMS
// SignedData bundle in PEM (-----BEGIN PKCS7----- / -----BEGIN CMS-----) or raw
// DER / BER (including Microsoft AD CS indefinite-length .p7b) encoding.
func ParsePKCS7Certificates(raw []byte) ([]*x509.Certificate, error) {
	return analyzer.ParsePKCS7Certificates(raw)
}

// BuildPKCS7DER builds a valid RFC 2315 / RFC 5652 DER-encoded PKCS#7 SignedData
// certificate-only (.p7b) bundle containing certs in the supplied order.
func BuildPKCS7DER(certs []*x509.Certificate) ([]byte, error) {
	if len(certs) == 0 {
		return nil, fmt.Errorf("cannot build PKCS#7 bundle from empty certificate slice")
	}

	var certBytes bytes.Buffer
	for i, c := range certs {
		if c == nil || len(c.Raw) == 0 {
			return nil, fmt.Errorf("certificate #%d is nil or missing DER bytes", i+1)
		}
		certBytes.Write(c.Raw)
	}

	emptySet := asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
		Bytes:      []byte{},
	}
	encapContentDER, err := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
	}{
		ContentType: oidPKCS7Data,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal PKCS#7 encapContentInfo: %w", err)
	}

	sd := pkcs7SignedData{
		Version:          1,
		DigestAlgorithms: emptySet,
		ContentInfo:      asn1.RawValue{FullBytes: encapContentDER},
		Certificates: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      certBytes.Bytes(),
		},
		SignerInfos: emptySet,
	}
	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal PKCS#7 SignedData: %w", err)
	}

	ci := pkcs7ContentInfo{
		ContentType: oidPKCS7SignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      sdDER,
		},
	}
	der, err := asn1.Marshal(ci)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal PKCS#7 ContentInfo: %w", err)
	}
	return der, nil
}
