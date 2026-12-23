// Package redisstore keeps Péage's challenges and registered keys in Redis 6.2
// or later.
//
// Its records are those of the npm package @peage/store-redis, so servers in
// Node.js and Go can share them.
package redisstore

import (
	"context"
	"errors"
	"time"

	peage "github.com/peage-dev/peage/go"
	"github.com/redis/go-redis/v9"
)

const defaultPrefix = "peage:"

var _ peage.Store = (*Store)(nil)

// Store is a peage.Store in Redis, which deletes challenges and keys when they
// expire. A record that can't be read counts as missing.
type Store struct {
	client redis.UniversalClient
	prefix string
}

// New returns a Store whose Redis keys start with "peage:".
func New(client redis.UniversalClient) *Store {
	return NewWithPrefix(client, defaultPrefix)
}

// NewWithPrefix returns a Store whose Redis keys start with prefix.
func NewWithPrefix(client redis.UniversalClient, prefix string) *Store {
	return &Store{client: client, prefix: prefix}
}

// SaveChallenge implements peage.Store.
func (s *Store) SaveChallenge(ctx context.Context, challenge peage.Challenge) error {
	record, err := encodeChallenge(challenge)
	if err != nil {
		return err
	}
	return s.set(ctx, s.challengeKey(challenge.Value, challenge.Platform), record, challenge.ExpiresAt)
}

// TakeChallenge implements peage.Store.
func (s *Store) TakeChallenge(
	ctx context.Context,
	value string,
	platform peage.Platform,
) (peage.Challenge, bool, error) {
	record, err := s.client.GetDel(ctx, s.challengeKey(value, platform)).Bytes()
	if err != nil {
		return peage.Challenge{}, false, ignoreMissing(err)
	}
	challenge, ok := decodeChallenge(record)
	return challenge, ok, nil
}

// SaveKey implements peage.Store.
func (s *Store) SaveKey(ctx context.Context, key peage.Key) error {
	record, err := encodeKey(key)
	if err != nil {
		return err
	}
	return s.set(ctx, s.keyKey(key.ID), record, key.ExpiresAt)
}

// LoadKey implements peage.Store.
func (s *Store) LoadKey(ctx context.Context, id string) (peage.Key, bool, error) {
	record, err := s.client.Get(ctx, s.keyKey(id)).Bytes()
	if err != nil {
		return peage.Key{}, false, ignoreMissing(err)
	}
	key, ok := decodeKey(id, record)
	return key, ok, nil
}

// DeleteKey deletes the key with this ID, if any.
func (s *Store) DeleteKey(ctx context.Context, id string) error {
	return s.client.Del(ctx, s.keyKey(id)).Err()
}

func (s *Store) challengeKey(value string, platform peage.Platform) string {
	return s.prefix + "challenge:" + string(platform) + ":" + value
}

func (s *Store) keyKey(id string) string {
	return s.prefix + "key:" + id
}

// set doesn't use the client's Set and SetArgs: they send a duration, or round
// the expiry down to the second.
func (s *Store) set(ctx context.Context, key string, record []byte, expiresAt time.Time) error {
	command := []any{"SET", key, record}
	if !expiresAt.IsZero() {
		command = append(command, "PXAT", expiresAt.UnixMilli())
	}
	return s.client.Do(ctx, command...).Err()
}

func ignoreMissing(err error) error {
	if errors.Is(err, redis.Nil) {
		return nil
	}
	return err
}
