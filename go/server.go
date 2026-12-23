package peage

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"regexp"
	"time"
)

const (
	challengeTTL = 5 * time.Minute
	// clockSkew is the tolerated difference with Apple's and Google's clocks.
	clockSkew = 5 * time.Minute
)

var challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// Server registers device keys and verifies the requests they sign.
type Server struct {
	store         Store
	appAttest     *AppAttestConfig
	playIntegrity *playIntegrityVerifier
	debugToken    string
	maxKeyAge     time.Duration
	maxBodyBytes  int64
	onEvent       func(context.Context, Event)
	logger        *slog.Logger
	now           func() time.Time
}

// New validates the config and returns a Server. With PlayIntegrity set, it also
// starts downloading Google's revocation list in the background, unless
// LoadRevokedSerialNumbers replaces it.
func New(config Config) (*Server, error) {
	if err := config.validate(); err != nil {
		return nil, err
	}
	server := &Server{
		store:        config.Store,
		debugToken:   config.DebugToken,
		maxKeyAge:    config.MaxKeyAge,
		maxBodyBytes: config.MaxBodyBytes,
		onEvent:      config.OnEvent,
		logger:       config.Logger,
		now:          time.Now,
	}
	if server.maxKeyAge == 0 {
		server.maxKeyAge = DefaultMaxKeyAge
	}
	if server.maxBodyBytes == 0 {
		server.maxBodyBytes = DefaultMaxBodyBytes
	}
	if server.logger == nil {
		server.logger = slog.Default()
	}
	if config.AppAttest != nil {
		appAttest := *config.AppAttest
		server.appAttest = &appAttest
	}
	if config.PlayIntegrity != nil {
		verifier, err := newPlayIntegrityVerifier(*config.PlayIntegrity, server.logger)
		if err != nil {
			return nil, err
		}
		server.playIntegrity = verifier
	}
	config.warnAboutUnsafeSettings(server.logger)
	return server, nil
}

func (s *Server) emit(ctx context.Context, event Event) {
	if s.onEvent != nil {
		s.onEvent(ctx, event)
	}
}

func (s *Server) requirePlatform(platform Platform) error {
	switch platform {
	case PlatformAppAttest:
		if s.appAttest != nil {
			return nil
		}
	case PlatformPlayIntegrity:
		if s.playIntegrity != nil {
			return nil
		}
	default:
		return refuse(CodeRequestMalformed, "unknown platform")
	}
	return refuse(CodePlatformDisabled, "platform "+string(platform)+" is not configured")
}

func (s *Server) createChallenge(ctx context.Context, platform Platform) (string, error) {
	if err := s.requirePlatform(platform); err != nil {
		return "", err
	}
	random := make([]byte, 32)
	rand.Read(random)
	value := base64.RawURLEncoding.EncodeToString(random)
	challenge := Challenge{Value: value, Platform: platform, ExpiresAt: s.now().Add(challengeTTL)}
	return value, s.store.SaveChallenge(ctx, challenge)
}

type registration struct {
	platform  Platform
	challenge string
	keyID     string
	proof     []byte
}

// attestedKey is what a platform's proof establishes about a key.
type attestedKey struct {
	publicKey     []byte
	appID         string
	environment   Environment
	serialNumbers []string
}

func (s *Server) register(ctx context.Context, request registration) error {
	if err := s.requirePlatform(request.platform); err != nil {
		return err
	}
	if !isCanonicalKeyID(request.keyID) {
		return refuse(CodeRequestMalformed, "keyId is not canonical base64 of 32 bytes")
	}
	if !challengePattern.MatchString(request.challenge) {
		return refuse(CodeRequestMalformed, "challenge is not 32 bytes of unpadded base64url")
	}

	challenge, found, err := s.store.TakeChallenge(ctx, request.challenge, request.platform)
	if err != nil {
		return err
	}
	now := s.now()
	if !found || !now.Before(challenge.ExpiresAt) {
		return refuse(CodeChallengeUnknown, "unknown, used or expired challenge")
	}

	attested, err := s.verifyAttestation(ctx, request, now)
	if err != nil {
		return err
	}
	existing, found, err := s.store.LoadKey(ctx, request.keyID)
	if err != nil {
		return err
	}
	if found && existing.Platform != request.platform {
		return refuse(CodeAttestationInvalid, "key is already registered for another platform")
	}
	return s.store.SaveKey(ctx, s.newKey(request, attested, now))
}

func (s *Server) verifyAttestation(ctx context.Context, request registration, now time.Time) (*attestedKey, error) {
	if request.platform == PlatformAppAttest {
		attested, err := s.appAttest.verifyAttestation(request, now)
		if err != nil {
			return nil, refuseBecause(CodeAttestationInvalid, err)
		}
		return attested, nil
	}

	revoked, err := s.playIntegrity.revocations.load(ctx)
	if err != nil {
		return nil, err
	}
	attested, err := s.playIntegrity.verifyAttestation(request, revoked, now)
	if err != nil {
		return nil, refuseBecause(CodeAttestationInvalid, err)
	}
	return attested, nil
}

func (s *Server) newKey(request registration, attested *attestedKey, now time.Time) Key {
	key := Key{
		ID:                                  request.keyID,
		Platform:                            request.platform,
		AppID:                               attested.appID,
		Environment:                         attested.environment,
		PublicKey:                           attested.publicKey,
		AttestedAt:                          now,
		AttestationCertificateSerialNumbers: attested.serialNumbers,
	}
	if s.maxKeyAge != KeysNeverExpire {
		key.ExpiresAt = now.Add(s.maxKeyAge)
	}
	return key
}

type signedRequest struct {
	keyID     string
	assertion []byte
	method    string
	path      string
	readBody  func() ([]byte, error)
}

// VerifiedRequest is a request Protect accepted.
type VerifiedRequest struct {
	// KeyID and Platform are empty for a debug request.
	KeyID    string
	Platform Platform
	// Debug is true when the request carried the debug token instead of a
	// signature.
	Debug bool
}

func (s *Server) verifyRequest(ctx context.Context, request signedRequest) (VerifiedRequest, []byte, error) {
	receivedAt := s.now()
	if !isCanonicalKeyID(request.keyID) {
		return VerifiedRequest{}, nil, refuse(CodeRequestMalformed, "keyId is not canonical base64 of 32 bytes")
	}
	if err := checkCanonicalRequest(request.method, request.path); err != nil {
		return VerifiedRequest{}, nil, refuseBecause(CodeRequestMalformed, err)
	}

	key, publicKey, err := s.loadUsableKey(ctx, request.keyID, receivedAt)
	if err != nil {
		return VerifiedRequest{}, nil, err
	}
	body, err := request.readBody()
	if err != nil {
		return VerifiedRequest{}, nil, err
	}
	if err := s.verifyAssertion(key.Platform, publicKey, request, sha256.Sum256(body), receivedAt); err != nil {
		return VerifiedRequest{}, nil, refuseBecause(CodeSignatureInvalid, err)
	}
	return VerifiedRequest{KeyID: key.ID, Platform: key.Platform}, body, nil
}

func (s *Server) loadUsableKey(ctx context.Context, id string, now time.Time) (Key, *ecdsa.PublicKey, error) {
	key, found, err := s.store.LoadKey(ctx, id)
	if err != nil {
		return Key{}, nil, err
	}
	if !found {
		return Key{}, nil, refuse(CodeKeyUnknown, "no key is registered under this keyId")
	}
	if s.maxKeyAge != KeysNeverExpire && !now.Before(key.AttestedAt.Add(s.maxKeyAge)) {
		return Key{}, nil, refuse(CodeKeyUnknown, "key reached the maximum age")
	}
	if err := s.checkKeyUsable(ctx, key); err != nil {
		return Key{}, nil, err
	}
	publicKey, err := parseP256PublicKey(key.PublicKey)
	if err != nil {
		return Key{}, nil, refuseBecause(CodeKeyUnknown, err)
	}
	return key, publicKey, nil
}

func (s *Server) checkKeyUsable(ctx context.Context, key Key) error {
	if err := s.requirePlatform(key.Platform); err != nil {
		return err
	}
	if key.AppID != s.appIDOf(key.Platform) {
		return refuse(CodeKeyUnknown, "key was registered by another app")
	}
	if key.Platform != PlatformPlayIntegrity {
		return nil
	}
	if err := checkNotRevoked(key.AttestationCertificateSerialNumbers, s.playIntegrity.revocations.latest(ctx)); err != nil {
		return refuseBecause(CodeKeyUnknown, err)
	}
	return nil
}

func (s *Server) appIDOf(platform Platform) string {
	if platform == PlatformAppAttest {
		return s.appAttest.AppID
	}
	return s.playIntegrity.packageName
}

func (s *Server) verifyAssertion(
	platform Platform,
	publicKey *ecdsa.PublicKey,
	request signedRequest,
	bodyDigest [sha256.Size]byte,
	receivedAt time.Time,
) error {
	verifies := func(clientDataHash []byte) bool {
		return verifySHA256Signature(publicKey, clientDataHash, request.assertion)
	}
	if platform == PlatformAppAttest {
		assertion, err := s.appAttest.decodeAssertion(request.assertion)
		if err != nil {
			return err
		}
		verifies = func(clientDataHash []byte) bool { return assertion.verifies(publicKey, clientDataHash) }
	}

	for _, bucket := range recentBuckets(receivedAt) {
		if verifies(clientDataHash(bucket, request.method, request.path, bodyDigest)) {
			return nil
		}
	}
	return errors.New("signature does not match any recent time bucket")
}

func (s *Server) checkDebugToken(received string) error {
	receivedDigest := sha256.Sum256([]byte(received))
	expectedDigest := sha256.Sum256([]byte(s.debugToken))
	if subtle.ConstantTimeCompare(receivedDigest[:], expectedDigest[:]) != 1 {
		return refuse(CodeSignatureInvalid, "debug token does not match")
	}
	return nil
}
