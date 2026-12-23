package redisstore

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	peage "github.com/peage-dev/peage/go"
	"github.com/redis/go-redis/v9"
)

const containerLifetime = "300"

var client *redis.Client

func TestMain(m *testing.M) {
	container, err := startRedis()
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not start Redis in Docker:", err)
		os.Exit(1)
	}
	code := m.Run()
	exec.Command("docker", "rm", "--force", container).Run()
	os.Exit(code)
}

// startRedis runs Redis on a free 127.0.0.1 port, for at most five minutes.
func startRedis() (string, error) {
	container, err := docker("run", "--detach", "--rm", "--publish", "127.0.0.1::6379",
		"redis:8-alpine", "timeout", containerLifetime, "redis-server")
	if err != nil {
		return "", err
	}
	address, err := docker("port", container, "6379/tcp")
	if err != nil {
		return container, err
	}
	client = redis.NewClient(&redis.Options{Addr: address})
	return container, waitForRedis()
}

func docker(arguments ...string) (string, error) {
	output, err := exec.Command("docker", arguments...).Output()
	return strings.TrimSpace(string(output)), err
}

func waitForRedis() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for {
		err := client.Ping(ctx).Err()
		if err == nil || ctx.Err() != nil {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

type sharedChallenge struct {
	Value     string
	Platform  peage.Platform
	ExpiresAt int64
}

type sharedKey struct {
	KeyID                               string
	Platform                            peage.Platform
	AppID                               string
	Environment                         peage.Environment
	PublicKey                           []byte
	AttestedAt                          int64
	ExpiresAt                           int64
	AttestationCertificateSerialNumbers []string
}

type sharedRecord struct {
	Description string
	RedisKey    string
	RedisValue  string
	Challenge   sharedChallenge
	Key         sharedKey
}

type sharedRecords struct {
	Challenges, Keys, UnreadableChallenges, UnreadableKeys []sharedRecord
}

func (c sharedChallenge) challenge() peage.Challenge {
	return peage.Challenge{Value: c.Value, Platform: c.Platform, ExpiresAt: time.UnixMilli(c.ExpiresAt)}
}

func (k sharedKey) key() peage.Key {
	key := peage.Key{
		ID:                                  k.KeyID,
		Platform:                            k.Platform,
		AppID:                               k.AppID,
		Environment:                         k.Environment,
		PublicKey:                           k.PublicKey,
		AttestedAt:                          time.UnixMilli(k.AttestedAt),
		AttestationCertificateSerialNumbers: k.AttestationCertificateSerialNumbers,
	}
	if k.ExpiresAt != 0 {
		key.ExpiresAt = time.UnixMilli(k.ExpiresAt)
	}
	return key
}

func readSharedRecords(t *testing.T) sharedRecords {
	t.Helper()
	content, err := os.ReadFile("../../tests/conformance/vectors/redis-records.json")
	if err != nil {
		t.Fatal(err)
	}
	var records sharedRecords
	if err := json.Unmarshal(content, &records); err != nil {
		t.Fatal(err)
	}
	return records
}

func expectRedisValue(t *testing.T, record sharedRecord, expiresAt int64) {
	t.Helper()
	value, err := client.Get(t.Context(), record.RedisKey).Result()
	if err != nil || value != record.RedisValue {
		t.Errorf("Redis holds %q (%v), want %q", value, err, record.RedisValue)
	}
	expiry, err := client.PExpireTime(t.Context(), record.RedisKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	if expiresAt == 0 && expiry != -1 || expiresAt != 0 && expiry.Milliseconds() != expiresAt {
		t.Errorf("Redis expires it at %d, want %d", expiry.Milliseconds(), expiresAt)
	}
}

func TestSharesChallengesWithNode(t *testing.T) {
	store := New(client)
	for _, record := range readSharedRecords(t).Challenges {
		t.Run(record.Description, func(t *testing.T) {
			want := record.Challenge.challenge()
			if err := store.SaveChallenge(t.Context(), want); err != nil {
				t.Fatal(err)
			}
			expectRedisValue(t, record, record.Challenge.ExpiresAt)
			got, found, err := store.TakeChallenge(t.Context(), want.Value, want.Platform)
			if err != nil || !found || got != want {
				t.Errorf("got %+v, %v, %v, want %+v", got, found, err, want)
			}
		})
	}
}

func TestSharesKeysWithNode(t *testing.T) {
	store := New(client)
	for _, record := range readSharedRecords(t).Keys {
		t.Run(record.Description, func(t *testing.T) {
			want := record.Key.key()
			if err := store.SaveKey(t.Context(), want); err != nil {
				t.Fatal(err)
			}
			expectRedisValue(t, record, record.Key.ExpiresAt)
			got, found, err := store.LoadKey(t.Context(), want.ID)
			if err != nil || !found || !reflect.DeepEqual(got, want) {
				t.Errorf("got %+v, %v, %v, want %+v", got, found, err, want)
			}
			if err := store.DeleteKey(t.Context(), want.ID); err != nil {
				t.Fatal(err)
			}
			if _, found, err := store.LoadKey(t.Context(), want.ID); found || err != nil {
				t.Errorf("after deletion, found is %v and the error %v", found, err)
			}
		})
	}
}

func TestMissesUnreadableRecords(t *testing.T) {
	store := New(client)
	records := readSharedRecords(t)
	for _, record := range records.UnreadableChallenges {
		client.Set(t.Context(), "peage:challenge:app-attest:unreadable", record.RedisValue, 0)
		_, found, err := store.TakeChallenge(t.Context(), "unreadable", peage.PlatformAppAttest)
		if found || err != nil {
			t.Errorf("challenge, %s: found is %v and the error %v", record.Description, found, err)
		}
	}
	for _, record := range records.UnreadableKeys {
		client.Set(t.Context(), "peage:key:unreadable", record.RedisValue, 0)
		if _, found, err := store.LoadKey(t.Context(), "unreadable"); found || err != nil {
			t.Errorf("key, %s: found is %v and the error %v", record.Description, found, err)
		}
	}
}

func TestHandsOutAChallengeOnce(t *testing.T) {
	store := NewWithPrefix(client, "once:")
	challenge := peage.Challenge{
		Value:     "challenge",
		Platform:  peage.PlatformAppAttest,
		ExpiresAt: time.Now().Add(time.Minute),
	}
	if err := store.SaveChallenge(t.Context(), challenge); err != nil {
		t.Fatal(err)
	}
	_, found, err := New(client).TakeChallenge(t.Context(), challenge.Value, challenge.Platform)
	if found || err != nil {
		t.Errorf("with another prefix, found is %v and the error %v", found, err)
	}
	_, found, err = store.TakeChallenge(t.Context(), challenge.Value, peage.PlatformPlayIntegrity)
	if found || err != nil {
		t.Errorf("for another platform, found is %v and the error %v", found, err)
	}

	var taken atomic.Int32
	var takers sync.WaitGroup
	for range 20 {
		takers.Go(func() {
			_, found, err := store.TakeChallenge(t.Context(), challenge.Value, challenge.Platform)
			if err != nil {
				t.Error(err)
			}
			if found {
				taken.Add(1)
			}
		})
	}
	takers.Wait()
	if taken.Load() != 1 {
		t.Errorf("handed out %d times, want 1", taken.Load())
	}
}

func TestReportsRedisFailures(t *testing.T) {
	unreachable := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1})
	defer unreachable.Close()
	store := New(unreachable)
	if _, found, err := store.LoadKey(t.Context(), "id"); found || err == nil {
		t.Errorf("LoadKey: found is %v and the error %v", found, err)
	}
	if _, found, err := store.TakeChallenge(t.Context(), "value", peage.PlatformAppAttest); found || err == nil {
		t.Errorf("TakeChallenge: found is %v and the error %v", found, err)
	}
}
