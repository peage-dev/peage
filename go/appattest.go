package peage

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"time"
)

const (
	appAttestProofMinBytes = 1 << 10
	appAttestProofMaxBytes = 64 << 10

	// Offsets in authData; see "The App Attest proof" in the wire format.
	flagsOffset              = 32
	signCountOffset          = 33
	aaguidOffset             = 37
	credentialIDLengthOffset = 53
	credentialIDOffset       = 55

	attestedCredentialDataFlag = 0x40
)

var (
	//go:embed roots/apple.pem
	appleRootPEM []byte
	appleRoots   = mustParsePEM(appleRootPEM)

	appAttestNonceOID    = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}
	appAttestNoncePrefix = []byte{0x30, 0x24, 0xa1, 0x22, 0x04, 0x20}

	aaguidProduction  = []byte("appattest\x00\x00\x00\x00\x00\x00\x00")
	aaguidDevelopment = []byte("appattestdevelop")
)

type appAttestProof struct {
	leaf, intermediate *x509.Certificate
	authData           []byte
}

func (c *AppAttestConfig) verifyAttestation(request registration, now time.Time) (*attestedKey, error) {
	proof, err := decodeAppAttestProof(request.proof)
	if err != nil {
		return nil, err
	}
	if err := verifyAppleChain(proof.leaf, proof.intermediate, now); err != nil {
		return nil, err
	}
	publicKey, err := asP256PublicKey(proof.leaf.PublicKey)
	if err != nil {
		return nil, err
	}
	if err := checkKeyIDMatches(publicKey, request.keyID); err != nil {
		return nil, err
	}
	if err := checkAppAttestNonce(proof, request.challenge); err != nil {
		return nil, err
	}
	if err := c.checkAuthData(proof.authData, request.keyID); err != nil {
		return nil, err
	}

	spki, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	return &attestedKey{publicKey: spki, appID: c.AppID, environment: c.environment()}, nil
}

func (c *AppAttestConfig) environment() Environment {
	if c.Environment == EnvironmentDevelopment {
		return EnvironmentDevelopment
	}
	return EnvironmentProduction
}

func decodeAppAttestProof(encoded []byte) (*appAttestProof, error) {
	if len(encoded) < appAttestProofMinBytes || len(encoded) > appAttestProofMaxBytes {
		return nil, errors.New("App Attest proof has an unexpected length")
	}
	decoded, err := decodeCBOR(encoded)
	if err != nil {
		return nil, err
	}
	proof, ok := decoded.(cborTextMap)
	if !ok {
		return nil, errors.New("App Attest proof is not a map with text keys")
	}
	if proof["fmt"] != "apple-appattest" {
		return nil, errors.New("App Attest proof fmt is not apple-appattest")
	}
	authData, ok := proof["authData"].([]byte)
	if !ok {
		return nil, errors.New("App Attest proof authData is not a byte string")
	}
	statement, ok := proof["attStmt"].(cborTextMap)
	if !ok {
		return nil, errors.New("App Attest proof attStmt is not a map with text keys")
	}
	certificates, ok := statement["x5c"].([]any)
	if !ok || len(certificates) != 2 {
		return nil, errors.New("App Attest proof x5c does not hold two certificates")
	}
	leaf, err := parseCBORCertificate(certificates[0])
	if err != nil {
		return nil, err
	}
	intermediate, err := parseCBORCertificate(certificates[1])
	if err != nil {
		return nil, err
	}
	return &appAttestProof{leaf: leaf, intermediate: intermediate, authData: authData}, nil
}

func parseCBORCertificate(value any) (*x509.Certificate, error) {
	der, ok := value.([]byte)
	if !ok {
		return nil, errors.New("App Attest certificate is not a byte string")
	}
	return x509.ParseCertificate(der)
}

func verifyAppleChain(leaf, intermediate *x509.Certificate, now time.Time) error {
	if leaf.IsCA {
		return errors.New("leaf certificate is a CA")
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	for _, root := range appleRoots {
		roots.AddCert(root)
	}
	intermediates.AddCert(intermediate)
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   withStartTolerance(now, leaf, intermediate),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}

// withStartTolerance returns the time to verify certificates at: now, or the
// start of one that begins within the tolerated clock difference.
func withStartTolerance(now time.Time, certificates ...*x509.Certificate) time.Time {
	verifiedAt := now
	for _, certificate := range certificates {
		start := certificate.NotBefore
		if start.After(verifiedAt) && !start.After(now.Add(clockSkew)) {
			verifiedAt = start
		}
	}
	return verifiedAt
}

func checkAppAttestNonce(proof *appAttestProof, challenge string) error {
	expected := sha256Of(proof.authData, sha256Of([]byte(challenge)))
	extension := extensionOf(proof.leaf, appAttestNonceOID)
	if !bytes.Equal(extension, append(bytes.Clone(appAttestNoncePrefix), expected...)) {
		return errors.New("App Attest nonce does not bind the issued challenge")
	}
	return nil
}

// extensionOf returns nil when the certificate has no such extension.
// x509.ParseCertificate refuses a certificate that has it twice.
func extensionOf(certificate *x509.Certificate, id asn1.ObjectIdentifier) []byte {
	for _, extension := range certificate.Extensions {
		if extension.Id.Equal(id) {
			return extension.Value
		}
	}
	return nil
}

func (c *AppAttestConfig) checkAuthData(authData []byte, keyID string) error {
	if len(authData) < credentialIDOffset {
		return errors.New("App Attest authData is too short")
	}
	if err := c.checkRPIDHash(authData); err != nil {
		return err
	}
	if authData[flagsOffset]&attestedCredentialDataFlag == 0 {
		return errors.New("App Attest authData has no attested credential")
	}
	if binary.BigEndian.Uint32(authData[signCountOffset:]) != 0 {
		return errors.New("App Attest signCount is not zero")
	}

	expectedAAGUID := aaguidProduction
	if c.environment() == EnvironmentDevelopment {
		expectedAAGUID = aaguidDevelopment
	}
	if !bytes.Equal(authData[aaguidOffset:credentialIDLengthOffset], expectedAAGUID) {
		return errors.New("App Attest AAGUID is for another environment")
	}

	credentialIDLength := int(binary.BigEndian.Uint16(authData[credentialIDLengthOffset:]))
	credentialID := authData[credentialIDOffset:]
	if len(credentialID) < credentialIDLength {
		return errors.New("App Attest credentialId is truncated")
	}
	expectedID, err := decodeKeyID(keyID)
	if err != nil {
		return err
	}
	if !bytes.Equal(credentialID[:credentialIDLength], expectedID) {
		return errors.New("App Attest credentialId is not the keyId")
	}
	return nil
}

// checkRPIDHash checks the first field of both authData and authenticatorData.
func (c *AppAttestConfig) checkRPIDHash(data []byte) error {
	if !bytes.Equal(data[:flagsOffset], sha256Of([]byte(c.AppID))) {
		return errors.New("App Attest rpIdHash is for another App ID")
	}
	return nil
}

type appAttestAssertion struct {
	authenticatorData, signature []byte
}

func (c *AppAttestConfig) decodeAssertion(encoded []byte) (*appAttestAssertion, error) {
	decoded, err := decodeCBOR(encoded)
	if err != nil {
		return nil, err
	}
	fields, ok := decoded.(cborTextMap)
	if !ok {
		return nil, errors.New("App Attest assertion is not a map with text keys")
	}
	authenticatorData, ok := fields["authenticatorData"].([]byte)
	if !ok || len(authenticatorData) < aaguidOffset {
		return nil, errors.New("App Attest authenticatorData is not a byte string of at least 37 bytes")
	}
	signature, ok := fields["signature"].([]byte)
	if !ok {
		return nil, errors.New("App Attest signature is not a byte string")
	}
	if err := c.checkRPIDHash(authenticatorData); err != nil {
		return nil, err
	}
	return &appAttestAssertion{authenticatorData: authenticatorData, signature: signature}, nil
}

// verifies hashes all of authenticatorData, which since iOS 27 is longer than
// its 37-byte header.
func (a *appAttestAssertion) verifies(publicKey *ecdsa.PublicKey, clientDataHash []byte) bool {
	return verifySHA256Signature(publicKey, sha256Of(a.authenticatorData, clientDataHash), a.signature)
}
