package peage

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"os"
	"slices"
	"testing"
	"time"
)

// iosRegistration is the one captured from a real device.
func iosRegistration(t *testing.T) (*AppAttestConfig, registration, time.Time) {
	t.Helper()
	settings, vector := acceptedVector(t, "registrations.json", PlatformAppAttest)
	var body struct{ Challenge, KeyID, Proof string }
	if err := json.Unmarshal(vector.Request.body(), &body); err != nil {
		t.Fatal(err)
	}
	request := registration{
		platform:  PlatformAppAttest,
		challenge: body.Challenge,
		keyID:     body.KeyID,
		proof:     decodeBase64URLForTest(t, body.Proof),
	}
	return settings.config().AppAttest, request, time.UnixMilli(vector.Now)
}

func TestToleratesACertificateThatStartsSoon(t *testing.T) {
	config, request, now := iosRegistration(t)
	if _, err := config.verifyAttestation(request, now); err != nil {
		t.Fatal(err)
	}
	proof, err := decodeAppAttestProof(request.proof)
	if err != nil {
		t.Fatal(err)
	}
	start := proof.leaf.NotBefore
	if _, err := config.verifyAttestation(request, start.Add(-5*time.Minute)); err != nil {
		t.Errorf("refused 5 minutes before the start: %v", err)
	}
	if _, err := config.verifyAttestation(request, start.Add(-5*time.Minute-time.Second)); err == nil {
		t.Error("accepted more than 5 minutes before the start")
	}
}

func TestLimitsAppAttestProofs(t *testing.T) {
	for _, size := range []int{1<<10 - 1, 64<<10 + 1} {
		_, err := decodeAppAttestProof(make([]byte, size))
		if err == nil || err.Error() != "App Attest proof has an unexpected length" {
			t.Errorf("error for %d bytes is %v", size, err)
		}
	}
}

func TestChecksAuthData(t *testing.T) {
	config, request, _ := iosRegistration(t)
	proof, err := decodeAppAttestProof(request.proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.checkAuthData(proof.authData, request.keyID); err != nil {
		t.Fatal(err)
	}
	flipped := func(offset int) []byte {
		authData := bytes.Clone(proof.authData)
		authData[offset] ^= 0x40
		return authData
	}
	malformed := map[string][]byte{
		"another app":              flipped(0),
		"no attested credential":   flipped(flagsOffset),
		"a signCount":              flipped(signCountOffset + 3),
		"another AAGUID":           flipped(aaguidOffset),
		"another credentialId":     flipped(credentialIDOffset),
		"a long credentialId":      flipped(credentialIDLengthOffset),
		"a truncated credentialId": proof.authData[:credentialIDOffset+31],
		"a truncated header":       proof.authData[:credentialIDOffset-1],
	}
	for name, authData := range malformed {
		if config.checkAuthData(authData, request.keyID) == nil {
			t.Errorf("accepted authData with %s", name)
		}
	}
}

func TestChecksTheWholeNonceExtension(t *testing.T) {
	_, request, _ := iosRegistration(t)
	proof, err := decodeAppAttestProof(request.proof)
	if err != nil {
		t.Fatal(err)
	}
	nonce := extensionOf(proof.leaf, appAttestNonceOID)
	otherPrefix := bytes.Clone(nonce)
	otherPrefix[2] = 0xa2
	for name, value := range map[string][]byte{
		"another prefix": otherPrefix,
		"extra bytes":    append(bytes.Clone(nonce), 0),
		"no value":       nil,
	} {
		leaf := &x509.Certificate{Extensions: []pkix.Extension{{Id: appAttestNonceOID, Value: value}}}
		changed := &appAttestProof{leaf: leaf, authData: proof.authData}
		if checkAppAttestNonce(changed, request.challenge) == nil {
			t.Errorf("accepted a nonce extension with %s", name)
		}
	}
}

func TestRefusesShortAuthenticatorData(t *testing.T) {
	config, _, _ := iosRegistration(t)
	encode := func(authenticatorData []byte) []byte {
		assertion := append([]byte{0xa2, 0x71}, "authenticatorData"...)
		assertion = append(assertion, 0x58, byte(len(authenticatorData)))
		assertion = append(assertion, authenticatorData...)
		assertion = append(append(assertion, 0x69), "signature"...)
		return append(assertion, 0x40)
	}
	authenticatorData := append(sha256Of([]byte(config.AppID)), 0, 0, 0, 0, 1)
	if _, err := config.decodeAssertion(encode(authenticatorData)); err != nil {
		t.Fatal(err)
	}
	if _, err := config.decodeAssertion(encode(authenticatorData[:36])); err == nil {
		t.Error("accepted 36 bytes of authenticatorData")
	}
}

func TestRefusesHostileCBOR(t *testing.T) {
	for name, encoded := range map[string][]byte{
		"nothing":             {},
		"a huge byte string":  {0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"a huge array":        {0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"deep nesting":        bytes.Repeat([]byte{0x81}, 60_000),
		"text that isn't UTF": {0x61, 0xff},
	} {
		if _, err := decodeCBOR(encoded); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestDecodesUnusedCBORValues(t *testing.T) {
	// {"a": true, "b": 1.5, "c": 32(""), "d": -1, "e": [], "f": h'01'}
	encoded := []byte("\xa6\x61a\xf5\x61b\xf9\x3e\x00\x61c\xd8\x20\x60\x61d\x20\x61e\x80\x61f\x41\x01")
	decoded, err := decodeCBOR(encoded)
	if err != nil {
		t.Fatal(err)
	}
	fields, ok := decoded.(cborTextMap)
	if !ok || len(fields) != 6 || !bytes.Equal(fields["f"].([]byte), []byte{1}) {
		t.Errorf("decoded %v", decoded)
	}
}

type testAuthority struct {
	certificate *x509.Certificate
	privateKey  *ecdsa.PrivateKey
}

func issue(t *testing.T, issuer *testAuthority, template x509.Certificate) *testAuthority {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.BasicConstraintsValid = true
	signer := &testAuthority{certificate: &template, privateKey: privateKey}
	if issuer != nil {
		signer = issuer
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, signer.certificate, &privateKey.PublicKey, signer.privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testAuthority{certificate: certificate, privateKey: privateKey}
}

// issueChain returns a leaf, authorities valid from start to end, and a root.
func issueChain(t *testing.T, length int, start, end time.Time) []*x509.Certificate {
	t.Helper()
	var chain []*x509.Certificate
	var issuer *testAuthority
	for i := range length {
		isRoot := i == 0
		template := x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject:      pkix.Name{CommonName: big.NewInt(int64(i)).String()},
			NotBefore:    start,
			NotAfter:     end,
			IsCA:         i < length-1,
		}
		if isRoot {
			template.NotBefore = start.AddDate(-10, 0, 0)
			template.NotAfter = end.AddDate(10, 0, 0)
		}
		issuer = issue(t, issuer, template)
		chain = append(chain, issuer.certificate)
	}
	slices.Reverse(chain)
	return chain
}

func TestChecksKeyAttestationDates(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	chain := issueChain(t, 3, start, end)
	roots := chain[2:]
	for _, test := range []struct {
		name     string
		now      time.Time
		accepted bool
	}{
		{"5 minutes before the start", start.Add(-5 * time.Minute), true},
		{"earlier", start.Add(-5*time.Minute - time.Second), false},
		{"at the end", end, true},
		{"after the end", end.Add(time.Second), false},
	} {
		if _, err := verifyAttestationChain(chain, roots, test.now); (err == nil) != test.accepted {
			t.Errorf("%s: error is %v", test.name, err)
		}
	}
}

func TestAcceptsRealChainsIssuedByACertificateThatIsNotACA(t *testing.T) {
	for _, device := range []string{"pixel-2", "xperia-10-iii"} {
		encoded, err := os.ReadFile(vectorsDirectory + "android-chains/" + device + ".pem")
		if err != nil {
			t.Fatal(err)
		}
		chain := mustParsePEM(encoded)
		if chain[1].IsCA {
			t.Errorf("%s: the attestation certificate is a CA", device)
		}
		if _, err := verifyAttestationChain(chain, googleRoots, time.Now()); err != nil {
			t.Errorf("%s: %v", device, err)
		}
		if _, err := readKeyDescription(chain); err != nil {
			t.Errorf("%s: %v", device, err)
		}
	}
}

func TestRefusesALeafSignedWithSHA1(t *testing.T) {
	now := time.Now()
	for algorithm, accepted := range map[x509.SignatureAlgorithm]bool{
		x509.ECDSAWithSHA256: true,
		x509.ECDSAWithSHA1:   false,
	} {
		template := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now, NotAfter: now.Add(time.Hour)}
		issuer := issue(t, nil, template)
		template.SignatureAlgorithm = algorithm
		leaf := issue(t, issuer, template)
		err := checkIssuedByAttestationCertificate(leaf.certificate, issuer.certificate)
		if (err == nil) != accepted {
			t.Errorf("error for %v is %v", algorithm, err)
		}
	}
}

func TestLimitsKeyAttestationChains(t *testing.T) {
	now := time.Now()
	for length, accepted := range map[int]bool{1: false, 8: true, 9: false} {
		var encoded [][]byte
		for _, certificate := range issueChain(t, length, now, now.Add(time.Hour)) {
			encoded = append(encoded, certificate.Raw)
		}
		if _, err := parseAttestationChain(encoded); (err == nil) != accepted {
			t.Errorf("error for %d certificates is %v", length, err)
		}
	}
}
