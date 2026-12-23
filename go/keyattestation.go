package peage

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	attestationMaxChainLength = 8

	securityLevelTrustedEnvironment = 1
	securityLevelStrongBox          = 2
	keyOriginGenerated              = 0
	bootStateVerified               = 0

	tagOrigin                   = 702
	tagRootOfTrust              = 704
	tagAttestationApplicationID = 709
)

var (
	//go:embed roots/google.pem
	googleRootsPEM []byte
	googleRoots    = mustParsePEM(googleRootsPEM)

	keyDescriptionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}
)

func mustParsePEM(encoded []byte) []*x509.Certificate {
	var certificates []*x509.Certificate
	for block, rest := pem.Decode(encoded); block != nil; block, rest = pem.Decode(rest) {
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			panic(err)
		}
		certificates = append(certificates, certificate)
	}
	return certificates
}

type keyAttestation struct {
	publicKey     *ecdsa.PublicKey
	serialNumbers []string
	// signerDigests are of the certificates that signed the app that made the key.
	signerDigests [][]byte
}

func verifyKeyAttestation(
	encodedChain [][]byte,
	challenge, packageName string,
	trustedRoots []*x509.Certificate,
	now time.Time,
) (*keyAttestation, error) {
	sentChain, err := parseAttestationChain(encodedChain)
	if err != nil {
		return nil, err
	}
	chain, err := verifyAttestationChain(sentChain, trustedRoots, now)
	if err != nil {
		return nil, err
	}
	description, err := readKeyDescription(sentChain)
	if err != nil {
		return nil, err
	}
	if err := description.check(challenge, packageName); err != nil {
		return nil, err
	}
	publicKey, err := asP256PublicKey(chain[0].PublicKey)
	if err != nil {
		return nil, err
	}

	attestation := &keyAttestation{publicKey: publicKey, signerDigests: description.application.signerDigests}
	for _, certificate := range chain {
		attestation.serialNumbers = append(attestation.serialNumbers, certificate.SerialNumber.Text(16))
	}
	return attestation, nil
}

func parseAttestationChain(encodedChain [][]byte) ([]*x509.Certificate, error) {
	if len(encodedChain) < 2 || len(encodedChain) > attestationMaxChainLength {
		return nil, errors.New("key attestation chain has an unexpected length")
	}
	chain := make([]*x509.Certificate, len(encodedChain))
	for i, der := range encodedChain {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		// Already refused by default, but GODEBUG=x509negativeserial=1 lets it in.
		if certificate.SerialNumber.Sign() < 0 {
			return nil, errors.New("key attestation certificate has a negative serial number")
		}
		chain[i] = certificate
	}
	return chain, nil
}

// verifyAttestationChain returns the chain with the device's copy of the root,
// which may have expired, replaced by the trusted one.
//
// x509.Certificate.Verify can't be used: factory certificates stay trusted after
// they expire, as Google advises, and the device sets the leaf's dates.
func verifyAttestationChain(sent, trustedRoots []*x509.Certificate, now time.Time) ([]*x509.Certificate, error) {
	last := len(sent) - 1
	rootIndex := slices.IndexFunc(trustedRoots, func(root *x509.Certificate) bool {
		return hasSamePublicKey(root, sent[last])
	})
	if rootIndex == -1 {
		return nil, errors.New("key attestation chain does not end in a trusted root")
	}
	root := trustedRoots[rootIndex]
	chain := append(slices.Clone(sent[:last]), root)

	if chain[0].IsCA {
		return nil, errors.New("leaf certificate is a CA")
	}
	isFactoryProvisioned := chain[last-1].Subject.SerialNumber != ""
	for i, certificate := range chain[:last] {
		if hasSamePublicKey(certificate, root) {
			return nil, errors.New("key attestation chain repeats its root")
		}
		issuer := chain[i+1]
		checkIssuer := checkIssuedBy
		if i == 0 {
			checkIssuer = checkIssuedByAttestationCertificate
		}
		if err := checkIssuer(certificate, issuer); err != nil {
			return nil, err
		}
		if issuer.NotBefore.After(now.Add(clockSkew)) {
			return nil, errors.New("certificate is not valid yet")
		}
		if now.After(issuer.NotAfter) && !isFactoryProvisioned {
			return nil, errors.New("certificate has expired")
		}
	}
	return chain, nil
}

func hasSamePublicKey(a, b *x509.Certificate) bool {
	return bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo)
}

func checkIssuedBy(certificate, issuer *x509.Certificate) error {
	if !issuer.IsCA {
		return errors.New("certificate is issued by a certificate that is not a CA")
	}
	if err := checkIssuerName(certificate, issuer); err != nil {
		return err
	}
	return certificate.CheckSignatureFrom(issuer)
}

// checkIssuedByAttestationCertificate accepts an issuer that is not a CA, as
// the attestation certificate of phones such as the Pixel 2 says it isn't one.
func checkIssuedByAttestationCertificate(leaf, issuer *x509.Certificate) error {
	if err := checkIssuerName(leaf, issuer); err != nil {
		return err
	}
	// Unlike CheckSignature, CheckSignatureFrom refuses SHA-1, but it needs a CA.
	authority := *issuer
	authority.BasicConstraintsValid = true
	authority.IsCA = true
	authority.KeyUsage = x509.KeyUsageCertSign
	return leaf.CheckSignatureFrom(&authority)
}

func checkIssuerName(certificate, issuer *x509.Certificate) error {
	if !bytes.Equal(certificate.RawIssuer, issuer.RawSubject) {
		return errors.New("certificate names another issuer than the next certificate")
	}
	return nil
}

type keyDescription struct {
	attestationSecurityLevel int
	keySecurityLevel         int
	challenge                []byte
	// origin and rootOfTrust are what the secure hardware vouches for.
	origin      *int
	rootOfTrust *rootOfTrust
	// application is what the operating system vouches for.
	application *attestedApplication
}

type rootOfTrust struct {
	deviceLocked bool
	bootState    int
}

type attestedApplication struct {
	packageNames  []string
	signerDigests [][]byte
}

// readKeyDescription refuses a description above the leaf. It is what stops a
// device from issuing a false certificate with its attested key, as the leaf's
// issuer doesn't have to be a CA.
func readKeyDescription(chain []*x509.Certificate) (*keyDescription, error) {
	for _, issuer := range chain[1:] {
		if extensionOf(issuer, keyDescriptionOID) != nil {
			return nil, errors.New("key attestation chain has a key description above the leaf")
		}
	}
	extension := extensionOf(chain[0], keyDescriptionOID)
	if extension == nil {
		return nil, errors.New("key attestation certificate has no key description")
	}
	description, err := parseKeyDescription(extension)
	if err != nil {
		return nil, fmt.Errorf("key description is malformed: %w", err)
	}
	return description, nil
}

func (d *keyDescription) check(challenge, packageName string) error {
	if !isHardwareBacked(d.attestationSecurityLevel) {
		return errors.New("key attestation was not made in secure hardware")
	}
	if !isHardwareBacked(d.keySecurityLevel) {
		return errors.New("attested key is not in secure hardware")
	}
	if !bytes.Equal(d.challenge, sha256Of([]byte(challenge))) {
		return errors.New("key attestation is for another challenge")
	}
	if d.origin == nil || *d.origin != keyOriginGenerated {
		return errors.New("key was not generated in secure hardware")
	}
	if d.rootOfTrust == nil || !d.rootOfTrust.deviceLocked || d.rootOfTrust.bootState != bootStateVerified {
		return errors.New("device does not have a locked bootloader with verified boot")
	}
	if d.application == nil || !slices.Contains(d.application.packageNames, packageName) {
		return errors.New("key attestation names a different package")
	}
	return nil
}

func isHardwareBacked(securityLevel int) bool {
	return securityLevel == securityLevelTrustedEnvironment || securityLevel == securityLevelStrongBox
}
