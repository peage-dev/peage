package peage

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	playIntegrityProofMaxBytes = 16 << 10
	verdictMaxAge              = 10 * time.Minute
	gcmIVBytes                 = 12
	gcmTagBytes                = 16
	es256SignatureBytes        = 64
)

type playIntegrityVerifier struct {
	packageName           string
	decryptionKey         []byte
	verificationKey       *ecdsa.PublicKey
	allowUnrecognizedApps bool
	trustedRoots          []*x509.Certificate
	revocations           *revocationList
}

func newPlayIntegrityVerifier(config PlayIntegrityConfig, logger *slog.Logger) (*playIntegrityVerifier, error) {
	if config.PackageName == "" {
		return nil, errors.New("peage: PlayIntegrity.PackageName is missing")
	}
	decryptionKey, err := parseDecryptionKey(config.DecryptionKey)
	if err != nil {
		return nil, err
	}
	verificationKey, err := parseVerificationKey(config.VerificationKey)
	if err != nil {
		return nil, err
	}
	trustedRoots := config.KeyAttestationRoots
	if trustedRoots == nil {
		trustedRoots = googleRoots
	}
	load := config.LoadRevokedSerialNumbers
	if load == nil {
		load = newGoogleRevocationList(logger).load
	}
	return &playIntegrityVerifier{
		packageName:           config.PackageName,
		decryptionKey:         decryptionKey,
		verificationKey:       verificationKey,
		allowUnrecognizedApps: config.AllowUnrecognizedApps,
		trustedRoots:          trustedRoots,
		revocations:           newRevocationList(load, logger),
	}, nil
}

func (v *playIntegrityVerifier) verifyAttestation(
	request registration,
	revoked map[string]struct{},
	now time.Time,
) (*attestedKey, error) {
	token, chain, err := decodePlayIntegrityProof(request.proof)
	if err != nil {
		return nil, err
	}
	attestation, err := verifyKeyAttestation(chain, request.challenge, v.packageName, v.trustedRoots, now)
	if err != nil {
		return nil, err
	}
	if err := checkKeyIDMatches(attestation.publicKey, request.keyID); err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(attestation.publicKey)
	if err != nil {
		return nil, err
	}

	verdict, err := v.openToken(token)
	if err != nil {
		return nil, err
	}
	nonce := sha256Of(sha256Of([]byte(request.challenge)), spki)
	if err := v.checkVerdict(verdict, nonce, attestation.signerDigests, now); err != nil {
		return nil, err
	}
	if err := checkNotRevoked(attestation.serialNumbers, revoked); err != nil {
		return nil, err
	}
	return &attestedKey{
		publicKey:     spki,
		appID:         v.packageName,
		environment:   verdict.environment(),
		serialNumbers: attestation.serialNumbers,
	}, nil
}

func decodePlayIntegrityProof(encoded []byte) (token string, chain [][]byte, err error) {
	if len(encoded) > playIntegrityProofMaxBytes {
		return "", nil, errors.New("Play Integrity proof is too large")
	}
	proof, err := parseJSONObject(encoded)
	if err != nil {
		return "", nil, err
	}
	if token, err = proof.text("integrityToken"); err != nil {
		return "", nil, err
	}
	certificates, err := proof.texts("certificateChain")
	if err != nil {
		return "", nil, err
	}
	for _, certificate := range certificates {
		der, err := base64.StdEncoding.DecodeString(certificate)
		if err != nil {
			return "", nil, err
		}
		chain = append(chain, der)
	}
	return token, chain, nil
}

// openToken decrypts the token, a JWE, and verifies the JWS inside.
func (v *playIntegrityVerifier) openToken(token string) (*playIntegrityVerdict, error) {
	jws, err := v.decryptToken(token)
	if err != nil {
		return nil, fmt.Errorf("Play Integrity token: %w", err)
	}
	payload, err := v.verifyJWS(string(jws))
	if err != nil {
		return nil, fmt.Errorf("Play Integrity verdict: %w", err)
	}
	return parseVerdict(payload)
}

func (v *playIntegrityVerifier) decryptToken(token string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 5 {
		return nil, errors.New("not a compact JWE")
	}
	if err := checkJOSEHeader(parts[0], map[string]string{"alg": "A256KW", "enc": "A256GCM"}); err != nil {
		return nil, err
	}
	decoded, err := decodeSegments(parts[1:])
	if err != nil {
		return nil, err
	}
	encryptedKey, iv, ciphertext, tag := decoded[0], decoded[1], decoded[2], decoded[3]
	if len(iv) != gcmIVBytes || len(tag) != gcmTagBytes {
		return nil, errors.New("IV or authentication tag has an unexpected length")
	}

	contentKey, err := unwrapAESKey(v.decryptionKey, encryptedKey)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(contentKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, iv, slices.Concat(ciphertext, tag), []byte(parts[0]))
}

func (v *playIntegrityVerifier) verifyJWS(jws string) ([]byte, error) {
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	if err := checkJOSEHeader(parts[0], map[string]string{"alg": "ES256"}); err != nil {
		return nil, err
	}
	decoded, err := decodeSegments(parts[1:])
	if err != nil {
		return nil, err
	}
	payload, signature := decoded[0], decoded[1]
	if len(signature) != es256SignatureBytes {
		return nil, errors.New("signature has an unexpected length")
	}
	r := new(big.Int).SetBytes(signature[:es256SignatureBytes/2])
	s := new(big.Int).SetBytes(signature[es256SignatureBytes/2:])
	if !ecdsa.Verify(v.verificationKey, sha256Of([]byte(parts[0]+"."+parts[1])), r, s) {
		return nil, errors.New("signature is invalid")
	}
	return payload, nil
}

func checkJOSEHeader(segment string, expected map[string]string) error {
	decoded, err := decodeUnpaddedBase64URL(segment)
	if err != nil {
		return err
	}
	header, err := parseJSONObject(decoded)
	if err != nil {
		return err
	}
	for name, value := range expected {
		if header[name] != value {
			return fmt.Errorf("%s is not %s", name, value)
		}
	}
	return nil
}

func decodeSegments(segments []string) ([][]byte, error) {
	decoded := make([][]byte, len(segments))
	for i, segment := range segments {
		var err error
		if decoded[i], err = decodeUnpaddedBase64URL(segment); err != nil {
			return nil, err
		}
	}
	return decoded, nil
}

// unwrapAESKey unwraps a 256-bit key as RFC 3394 defines.
func unwrapAESKey(wrappingKey, wrapped []byte) ([]byte, error) {
	const blockCount = 4
	if len(wrapped) != (blockCount+1)*8 {
		return nil, errors.New("encrypted key has an unexpected length")
	}
	block, err := aes.NewCipher(wrappingKey)
	if err != nil {
		return nil, err
	}

	var buffer [aes.BlockSize]byte
	check := buffer[:8]
	copy(check, wrapped)
	key := bytes.Clone(wrapped[8:])
	for step := uint64(6 * blockCount); step > 0; step-- {
		register := key[(step-1)%blockCount*8:][:8]
		binary.BigEndian.PutUint64(check, binary.BigEndian.Uint64(check)^step)
		copy(buffer[8:], register)
		block.Decrypt(buffer[:], buffer[:])
		copy(register, buffer[8:])
	}
	if subtle.ConstantTimeCompare(check, bytes.Repeat([]byte{0xa6}, 8)) != 1 {
		return nil, errors.New("not encrypted for the configured decryption key")
	}
	return key, nil
}

type playIntegrityVerdict struct {
	requestPackageName string
	nonce              []byte
	requestedAt        time.Time
	appRecognition     string
	appPackageName     string
	signerDigests      [][]byte
	deviceRecognition  []string
}

func parseVerdict(payload []byte) (*playIntegrityVerdict, error) {
	root, err := parseJSONObject(payload)
	if err != nil {
		return nil, err
	}
	var verdict playIntegrityVerdict
	if err := verdict.readRequestDetails(root); err != nil {
		return nil, err
	}
	if err := verdict.readAppIntegrity(root); err != nil {
		return nil, err
	}
	device, err := root.object("deviceIntegrity")
	if err != nil {
		return nil, err
	}
	if device["deviceRecognitionVerdict"] != nil {
		if verdict.deviceRecognition, err = device.texts("deviceRecognitionVerdict"); err != nil {
			return nil, err
		}
	}
	return &verdict, nil
}

func (v *playIntegrityVerdict) readRequestDetails(root jsonObject) error {
	details, err := root.object("requestDetails")
	if err != nil {
		return err
	}
	if v.requestPackageName, err = details.text("requestPackageName"); err != nil {
		return err
	}
	nonce, err := details.text("nonce")
	if err != nil {
		return err
	}
	if v.nonce, err = decodeBase64URL(nonce); err != nil {
		return err
	}
	timestamp, err := details.text("timestampMillis")
	if err != nil {
		return err
	}
	milliseconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return err
	}
	v.requestedAt = time.UnixMilli(milliseconds)
	return nil
}

// readAppIntegrity leaves the package and digests empty when Google didn't
// evaluate the app.
func (v *playIntegrityVerdict) readAppIntegrity(root jsonObject) error {
	app, err := root.object("appIntegrity")
	if err != nil {
		return err
	}
	if v.appRecognition, err = app.text("appRecognitionVerdict"); err != nil {
		return err
	}
	if app["packageName"] != nil {
		if v.appPackageName, err = app.text("packageName"); err != nil {
			return err
		}
	}
	if app["certificateSha256Digest"] == nil {
		return nil
	}
	digests, err := app.texts("certificateSha256Digest")
	if err != nil {
		return err
	}
	for _, encoded := range digests {
		digest, err := decodeBase64URL(encoded)
		if err != nil {
			return err
		}
		v.signerDigests = append(v.signerDigests, digest)
	}
	return nil
}

// decodeBase64URL accepts padding: Google returns the nonce as the client sent it.
func decodeBase64URL(value string) ([]byte, error) {
	return decodeUnpaddedBase64URL(strings.TrimRight(value, "="))
}

func (v *playIntegrityVerdict) environment() Environment {
	if v.appRecognition == "PLAY_RECOGNIZED" {
		return EnvironmentProduction
	}
	return EnvironmentDevelopment
}

func (v *playIntegrityVerifier) checkVerdict(
	verdict *playIntegrityVerdict,
	expectedNonce []byte,
	keySignerDigests [][]byte,
	now time.Time,
) error {
	if verdict.requestPackageName != v.packageName || verdict.appPackageName != v.packageName {
		return errors.New("Play Integrity verdict names a different package")
	}
	if !bytes.Equal(verdict.nonce, expectedNonce) {
		return errors.New("Play Integrity nonce does not bind the issued challenge and key")
	}
	if verdict.requestedAt.Before(now.Add(-verdictMaxAge)) {
		return errors.New("Play Integrity verdict is too old")
	}
	if verdict.requestedAt.After(now.Add(clockSkew)) {
		return errors.New("Play Integrity verdict is from the future")
	}
	if !v.acceptsApp(verdict.appRecognition) {
		return fmt.Errorf("Play Integrity app verdict is %q", verdict.appRecognition)
	}
	if !slices.Contains(verdict.deviceRecognition, "MEETS_DEVICE_INTEGRITY") {
		return errors.New("Play Integrity verdict does not meet device integrity")
	}
	return checkSameSigner(verdict.signerDigests, keySignerDigests)
}

func (v *playIntegrityVerifier) acceptsApp(recognition string) bool {
	return recognition == "PLAY_RECOGNIZED" ||
		v.allowUnrecognizedApps && recognition == "UNRECOGNIZED_VERSION"
}

// checkSameSigner ties the app that asked for the verdict to the one that
// generated the key.
func checkSameSigner(verdictDigests, keyDigests [][]byte) error {
	for _, digest := range verdictDigests {
		if slices.ContainsFunc(keyDigests, func(other []byte) bool { return bytes.Equal(digest, other) }) {
			return nil
		}
	}
	return errors.New("Play Integrity verdict and key attestation name different signing certificates")
}
