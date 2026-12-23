package peage

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"time"
)

const (
	// DefaultMaxKeyAge is how long a key is accepted when Config.MaxKeyAge is 0.
	DefaultMaxKeyAge = 30 * 24 * time.Hour
	// KeysNeverExpire is the Config.MaxKeyAge that keeps keys forever.
	KeysNeverExpire time.Duration = math.MaxInt64
	// DefaultMaxBodyBytes is the body limit when Config.MaxBodyBytes is 0.
	DefaultMaxBodyBytes = 1 << 20

	debugTokenMinLength = 32
)

var appIDPattern = regexp.MustCompile(`^[A-Z0-9]{10}(\.[^.\s]+)+$`)

// Environment tells keys of released apps from keys of development builds.
type Environment string

const (
	// EnvironmentProduction covers TestFlight, the App Store and Google Play.
	EnvironmentProduction Environment = "production"
	// EnvironmentDevelopment covers Xcode builds on iOS and apps Play doesn't recognize on Android.
	EnvironmentDevelopment Environment = "development"
)

// Config configures a Server. At least one platform must be set; requests for
// the other are refused.
type Config struct {
	// Store keeps issued challenges and registered keys.
	Store Store

	AppAttest     *AppAttestConfig
	PlayIntegrity *PlayIntegrityConfig

	// DebugToken is for development only: a request that carries it is accepted
	// without a key or a signature. At least 32 characters. Allowed only when
	// every configured platform accepts development builds.
	DebugToken string

	// MaxKeyAge is how long after its registration a key is accepted. The client
	// then registers a new one. Defaults to DefaultMaxKeyAge.
	MaxKeyAge time.Duration

	// MaxBodyBytes limits the body Protect reads, both as received and once
	// decompressed. Defaults to DefaultMaxBodyBytes.
	MaxBodyBytes int64

	// OnEvent, if set, is called for each registration and protected request the
	// server accepts or refuses. It runs before the response is sent.
	OnEvent func(context.Context, Event)

	// Logger defaults to slog.Default().
	Logger *slog.Logger
}

// AppAttestConfig enables iOS.
type AppAttestConfig struct {
	// AppID is "<Team ID>.<bundle identifier>".
	AppID string
	// Environment defaults to EnvironmentProduction, which covers TestFlight and the App
	// Store. EnvironmentDevelopment accepts Xcode builds instead.
	Environment Environment
}

// PlayIntegrityConfig enables Android. The server downloads Google's list of
// revoked attestation certificates about once a day, unless
// LoadRevokedSerialNumbers is set.
type PlayIntegrityConfig struct {
	PackageName string
	// DecryptionKey is the AES-256 key from Play Console, in base64.
	DecryptionKey string
	// VerificationKey is the P-256 key from Play Console, in base64 SPKI DER.
	VerificationKey string

	// AllowUnrecognizedApps also accepts debug builds, and with them any
	// repackaged copy of the app. Never set it in production.
	AllowUnrecognizedApps bool

	// KeyAttestationRoots replaces Google's attestation roots. Only for tests.
	KeyAttestationRoots []*x509.Certificate

	// LoadRevokedSerialNumbers replaces the download of Google's list. It returns
	// serial numbers in lowercase hex without leading zeros. It is called on every
	// registration and signed Android request, so it should return a cached set.
	LoadRevokedSerialNumbers func(context.Context) (map[string]struct{}, error)
}

func (c Config) validate() error {
	if c.Store == nil {
		return errors.New("peage: Config.Store is missing")
	}
	if c.AppAttest == nil && c.PlayIntegrity == nil {
		return errors.New("peage: Config needs AppAttest, PlayIntegrity, or both")
	}
	if c.MaxKeyAge < 0 {
		return errors.New("peage: Config.MaxKeyAge must not be negative")
	}
	if c.MaxBodyBytes < 0 {
		return errors.New("peage: Config.MaxBodyBytes must not be negative")
	}
	if c.AppAttest != nil {
		if err := c.AppAttest.validate(); err != nil {
			return err
		}
	}
	return c.validateDebugToken()
}

func (c AppAttestConfig) validate() error {
	if !appIDPattern.MatchString(c.AppID) {
		return errors.New(`peage: AppAttest.AppID must be "<Team ID>.<bundle identifier>"`)
	}
	switch c.Environment {
	case "", EnvironmentProduction, EnvironmentDevelopment:
		return nil
	default:
		return fmt.Errorf("peage: unknown AppAttest.Environment %q", c.Environment)
	}
}

func (c Config) validateDebugToken() error {
	if c.DebugToken == "" {
		return nil
	}
	if len(c.DebugToken) < debugTokenMinLength {
		return fmt.Errorf("peage: Config.DebugToken must be at least %d characters", debugTokenMinLength)
	}
	if c.AppAttest != nil && c.AppAttest.Environment != EnvironmentDevelopment {
		return errors.New("peage: Config.DebugToken needs AppAttest.Environment to be EnvironmentDevelopment")
	}
	if c.PlayIntegrity != nil && !c.PlayIntegrity.AllowUnrecognizedApps {
		return errors.New("peage: Config.DebugToken needs PlayIntegrity.AllowUnrecognizedApps")
	}
	return nil
}

func (c Config) warnAboutUnsafeSettings(logger *slog.Logger) {
	if c.AppAttest != nil && c.AppAttest.Environment == EnvironmentDevelopment {
		logger.Warn("peage: App Attest accepts development attestations")
	}
	if c.PlayIntegrity != nil && c.PlayIntegrity.AllowUnrecognizedApps {
		logger.Warn("peage: Play Integrity accepts apps Play does not recognize")
	}
	if c.PlayIntegrity != nil && c.PlayIntegrity.KeyAttestationRoots != nil {
		logger.Warn("peage: key attestation trusts the configured roots instead of Google's")
	}
	if c.DebugToken != "" {
		logger.Warn("peage: requests carrying the debug token skip attestation")
	}
}

func parseDecryptionKey(encoded string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, errors.New("peage: PlayIntegrity.DecryptionKey must be a base64 AES-256 key")
	}
	return key, nil
}

func parseVerificationKey(encoded string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err == nil {
		if key, err := parseP256PublicKey(der); err == nil {
			return key, nil
		}
	}
	return nil, errors.New("peage: PlayIntegrity.VerificationKey must be a base64 P-256 public key")
}

func parseP256PublicKey(spki []byte) (*ecdsa.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, err
	}
	return asP256PublicKey(key)
}

func asP256PublicKey(key any) (*ecdsa.PublicKey, error) {
	ecdsaKey, ok := key.(*ecdsa.PublicKey)
	if !ok || ecdsaKey.Curve != elliptic.P256() {
		return nil, errors.New("key is not P-256")
	}
	return ecdsaKey, nil
}
