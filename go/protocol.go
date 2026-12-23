package peage

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// ChallengePath and SolvePath are where clients register by default.
const (
	ChallengePath = "/peage/challenge"
	SolvePath     = "/peage/solve"
)

const (
	headerKeyID      = "X-Peage-KeyId"
	headerAssertion  = "X-Peage-Assertion"
	headerDebugToken = "X-Peage-Debug-Token"

	bucketSeconds = 30
)

var methodPattern = regexp.MustCompile(`^[A-Z]+$`)

func bucketOf(unixSeconds int64) int64 {
	return unixSeconds / bucketSeconds * bucketSeconds
}

func recentBuckets(now time.Time) [3]int64 {
	current := bucketOf(now.Unix())
	return [3]int64{current, current - bucketSeconds, current + bucketSeconds}
}

func checkCanonicalRequest(method, path string) error {
	if !methodPattern.MatchString(method) {
		return errors.New("method is not made of the letters A-Z")
	}
	if strings.ContainsAny(path, "\r\n") {
		return errors.New("path contains CR or LF")
	}
	return nil
}

func canonicalRequestBytes(bucket int64, method, path string, bodyDigest [sha256.Size]byte) []byte {
	prefix := fmt.Appendf(nil, "peage-request-v1\n%d\n%s\n%s\n", bucket, method, path)
	return append(prefix, bodyDigest[:]...)
}

func clientDataHash(bucket int64, method, path string, bodyDigest [sha256.Size]byte) []byte {
	return sha256Of(canonicalRequestBytes(bucket, method, path, bodyDigest))
}

func sha256Of(parts ...[]byte) []byte {
	digest := sha256.Sum256(bytes.Join(parts, nil))
	return digest[:]
}

// verifySHA256Signature verifies a DER signature made by an API that hashes the
// message itself, as Apple's and Android's do.
func verifySHA256Signature(publicKey *ecdsa.PublicKey, message, signature []byte) bool {
	return ecdsa.VerifyASN1(publicKey, sha256Of(message), signature)
}

// decodeKeyID accepts only the one spelling a keyId has: base64 of 32 bytes,
// padded, with its unused bits at zero.
func decodeKeyID(id string) ([]byte, error) {
	decoded, err := base64.StdEncoding.Strict().DecodeString(id)
	if err != nil || len(decoded) != sha256.Size || len(id) != base64.StdEncoding.EncodedLen(sha256.Size) {
		return nil, errors.New("keyId is not canonical base64 of 32 bytes")
	}
	return decoded, nil
}

func isCanonicalKeyID(id string) bool {
	_, err := decodeKeyID(id)
	return err == nil
}

// checkKeyIDMatches compares a keyId with the hash of the uncompressed point.
func checkKeyIDMatches(publicKey *ecdsa.PublicKey, id string) error {
	expected, err := decodeKeyID(id)
	if err != nil {
		return err
	}
	point, err := publicKey.Bytes()
	if err != nil {
		return err
	}
	if !bytes.Equal(sha256Of(point), expected) {
		return errors.New("keyId does not match the attested public key")
	}
	return nil
}

// decodeUnpaddedBase64URL also refuses line breaks, which encoding/base64 skips.
func decodeUnpaddedBase64URL(value string) ([]byte, error) {
	if strings.ContainsAny(value, "\r\n") {
		return nil, errors.New("base64url contains a line break")
	}
	return base64.RawURLEncoding.DecodeString(value)
}
