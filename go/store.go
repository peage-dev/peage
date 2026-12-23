package peage

import (
	"context"
	"sync"
	"time"
)

// Platform is a platform as it is named on the wire.
type Platform string

// The platforms a key can come from.
const (
	PlatformAppAttest     Platform = "app-attest"
	PlatformPlayIntegrity Platform = "play-integrity"
)

// Challenge is an issued challenge, as the store keeps it.
type Challenge struct {
	Value     string
	Platform  Platform
	ExpiresAt time.Time
}

// Key is a registered device key.
type Key struct {
	ID       string
	Platform Platform
	// AppID is the App Attest App ID or the Android package name.
	AppID       string
	Environment Environment
	// PublicKey is SPKI DER.
	PublicKey  []byte
	AttestedAt time.Time
	// ExpiresAt is zero when the key never expires.
	ExpiresAt time.Time
	// AttestationCertificateSerialNumbers is only set on Android.
	AttestationCertificateSerialNumbers []string
}

// Store keeps issued challenges and registered keys. An error means the store
// failed: the request is answered with a 500.
type Store interface {
	// SaveChallenge keeps a challenge, at least until it expires.
	SaveChallenge(ctx context.Context, challenge Challenge) error

	// TakeChallenge removes and returns a challenge atomically, so that it can't
	// be used twice (e.g. Redis GETDEL). It returns false if there is none.
	TakeChallenge(ctx context.Context, value string, platform Platform) (Challenge, bool, error)

	// SaveKey keeps a key, replacing the one with the same ID. Keys should be
	// deleted when they expire, or those of devices that never come back pile up.
	SaveKey(ctx context.Context, key Key) error

	// LoadKey returns the key with this ID, or false. It must find a key as soon as
	// SaveKey has returned, so it can't read from a lagging replica.
	LoadKey(ctx context.Context, id string) (Key, bool, error)
}

type challengeID struct {
	value    string
	platform Platform
}

// MemoryStore is a Store for development and tests: it is lost on restart.
type MemoryStore struct {
	mutex      sync.Mutex
	challenges map[challengeID]Challenge
	keys       map[string]Key
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{challenges: map[challengeID]Challenge{}, keys: map[string]Key{}}
}

// SaveChallenge implements Store.
func (s *MemoryStore) SaveChallenge(_ context.Context, challenge Challenge) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.deleteExpiredChallenges()
	s.challenges[challengeID{challenge.Value, challenge.Platform}] = challenge
	return nil
}

func (s *MemoryStore) deleteExpiredChallenges() {
	now := time.Now()
	for id, challenge := range s.challenges {
		if now.After(challenge.ExpiresAt) {
			delete(s.challenges, id)
		}
	}
}

// TakeChallenge implements Store.
func (s *MemoryStore) TakeChallenge(_ context.Context, value string, platform Platform) (Challenge, bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	id := challengeID{value, platform}
	challenge, ok := s.challenges[id]
	if !ok {
		return Challenge{}, false, nil
	}
	delete(s.challenges, id)
	return challenge, true, nil
}

// SaveKey implements Store.
func (s *MemoryStore) SaveKey(_ context.Context, key Key) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.keys[key.ID] = key
	return nil
}

// LoadKey implements Store.
func (s *MemoryStore) LoadKey(_ context.Context, id string) (Key, bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	key, ok := s.keys[id]
	return key, ok, nil
}

// DeleteKey deletes the key with this ID, if any.
func (s *MemoryStore) DeleteKey(_ context.Context, id string) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	delete(s.keys, id)
	return nil
}
