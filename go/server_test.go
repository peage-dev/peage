package peage

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testDebugToken = "debug-token-for-tests-0123456789abcdef"

func acceptedVector(t *testing.T, name string, platform Platform) (vectorServer, httpVector) {
	t.Helper()
	file := readVectors[vectorFile](t, name)
	vector := findVector(t, file, func(vector httpVector) bool {
		if len(vector.StoredKeys) > 0 && vector.StoredKeys[0].Platform != platform {
			return false
		}
		if len(vector.StoredKeys) == 0 && (vector.RegisteredKey == nil || vector.RegisteredKey.Platform != platform) {
			return false
		}
		return vector.Response.Status < 300
	})
	return file.Servers[vector.Server], vector
}

func newDebugServer(t *testing.T) *Server {
	t.Helper()
	server, err := New(Config{
		Store:        NewMemoryStore(),
		AppAttest:    &AppAttestConfig{AppID: "ABCDE12345.com.example.app", Environment: EnvironmentDevelopment},
		DebugToken:   testDebugToken,
		MaxBodyBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func serveRequest(handler http.Handler, r *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, r)
	return recorder
}

func TestIssuesAChallenge(t *testing.T) {
	server := newDebugServer(t)
	now := time.Now()
	server.now = func() time.Time { return now }
	request := httptest.NewRequest("POST", ChallengePath, strings.NewReader(`{"platform":"app-attest"}`))
	response := serveRequest(server.RegistrationHandler(), request)

	var body struct{ Challenge string }
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !challengePattern.MatchString(body.Challenge) {
		t.Errorf("challenge is %q", body.Challenge)
	}
	stored, found, err := server.store.TakeChallenge(t.Context(), body.Challenge, PlatformAppAttest)
	if err != nil {
		t.Fatal(err)
	}
	if !found || !stored.ExpiresAt.Equal(now.Add(5*time.Minute)) {
		t.Errorf("stored challenge is %+v", stored)
	}
}

func TestAcceptsAChallengeOnce(t *testing.T) {
	settings, vector := acceptedVector(t, "registrations.json", PlatformPlayIntegrity)
	server := newVectorServer(t, settings.config(), vector)
	var accepted, refused atomic.Int32
	var requests sync.WaitGroup
	for range 10 {
		requests.Go(func() {
			request := httptest.NewRequest("POST", SolvePath, bytes.NewReader(vector.Request.body()))
			response := serveRequest(server.SolveHandler(), request)
			switch {
			case response.Code == http.StatusNoContent:
				accepted.Add(1)
			case response.Header().Get("WWW-Authenticate") == `Peage error="unknown_challenge"`:
				refused.Add(1)
			}
		})
	}
	requests.Wait()
	if accepted.Load() != 1 || refused.Load() != 9 {
		t.Errorf("accepted %d and refused %d", accepted.Load(), refused.Load())
	}
}

func TestLimitsRegistrationBodies(t *testing.T) {
	server := newDebugServer(t)
	for _, contentLength := range []int64{128<<10 + 1, -1} {
		request := httptest.NewRequest("POST", SolvePath, bytes.NewReader(make([]byte, 128<<10+1)))
		request.ContentLength = contentLength
		if response := serveRequest(server.SolveHandler(), request); response.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("status is %d with content length %d", response.Code, contentLength)
		}
	}
}

func TestReadsAChunkedBody(t *testing.T) {
	settings, vector := acceptedVector(t, "protected-requests.json", PlatformPlayIntegrity)
	var received []byte
	var verified VerifiedRequest
	route := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		received, _ = io.ReadAll(r.Body)
		verified, _ = FromContext(r.Context())
	})
	server := newVectorServer(t, settings.config(), vector)

	var message bytes.Buffer
	fmt.Fprintf(&message, "%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n", vector.Request.Method, vector.Request.Target)
	for name, value := range vector.Request.Headers {
		fmt.Fprintf(&message, "%s: %s\r\n", name, value)
	}
	message.WriteString("Transfer-Encoding: chunked\r\n\r\n")
	if body := vector.Request.body(); len(body) > 0 {
		fmt.Fprintf(&message, "%x\r\n%s\r\n", len(body), body)
	}
	message.WriteString("0\r\n\r\n")

	response := sendBytes(t, server.Protect(route), message.Bytes())
	if response.StatusCode != http.StatusOK || !bytes.Equal(received, vector.Request.body()) {
		t.Errorf("status is %d and the route read %q", response.StatusCode, received)
	}
	if verified.KeyID != vector.StoredKeys[0].KeyID || verified.Platform != PlatformPlayIntegrity || verified.Debug {
		t.Errorf("verified request is %+v", verified)
	}
}

func TestGivesTheRouteTheDecodedBody(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	io.WriteString(writer, "hello")
	writer.Close()
	request := httptest.NewRequest("POST", "/orders", &compressed)
	request.Header.Set(headerDebugToken, testDebugToken)
	request.Header.Set("Content-Encoding", "gzip")

	route := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "hello" || r.ContentLength != 5 {
			t.Errorf("route read %q (%v), content length %d", body, err, r.ContentLength)
		}
		if _, present := r.Header["Content-Encoding"]; present {
			t.Error("Content-Encoding is still there")
		}
		if verified, ok := FromContext(r.Context()); !ok || !verified.Debug {
			t.Errorf("verified request is %+v", verified)
		}
	})
	if response := serveRequest(newDebugServer(t).Protect(route), request); response.Code != http.StatusOK {
		t.Errorf("status is %d", response.Code)
	}
}

func TestLimitsDecompressedBodies(t *testing.T) {
	for size, status := range map[int]int{1024: http.StatusOK, 1025: http.StatusRequestEntityTooLarge} {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		writer.Write(make([]byte, size))
		writer.Close()
		request := httptest.NewRequest("POST", "/orders", &compressed)
		request.Header.Set(headerDebugToken, testDebugToken)
		request.Header.Set("Content-Encoding", "gzip")
		route := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
		if response := serveRequest(newDebugServer(t).Protect(route), request); response.Code != status {
			t.Errorf("status for %d bytes is %d, want %d", size, response.Code, status)
		}
	}
}

func TestDoesNotLogCancelledRequests(t *testing.T) {
	settings, vector := acceptedVector(t, "protected-requests.json", PlatformPlayIntegrity)
	for _, isCancelled := range []bool{true, false} {
		var logs bytes.Buffer
		server := newVectorServer(t, settings.config(), vector)
		server.logger = slog.New(slog.NewTextHandler(&logs, nil))
		server.store = failingStore{}
		ctx, cancel := context.WithCancel(t.Context())
		if isCancelled {
			cancel()
		}
		request := httptest.NewRequestWithContext(ctx, vector.Request.Method, "/", nil)
		for name, value := range vector.Request.Headers {
			request.Header.Set(name, value)
		}
		response := serveRequest(server.Protect(http.NotFoundHandler()), request)
		cancel()
		if response.Code != http.StatusInternalServerError || (logs.Len() == 0) != isCancelled {
			t.Errorf("cancelled %v: status %d, logs %q", isCancelled, response.Code, logs.String())
		}
	}
}

func TestRefusesAURLWithABadPort(t *testing.T) {
	request := httptest.NewRequest("GET", "/", nil)
	request.RequestURI = "http://localhost:80a/orders"
	request.Header.Set(headerDebugToken, testDebugToken)
	response := serveRequest(newDebugServer(t).Protect(http.NotFoundHandler()), request)
	if response.Code != http.StatusBadRequest {
		t.Errorf("status is %d", response.Code)
	}
}

type failingStore struct{ *MemoryStore }

func (failingStore) LoadKey(context.Context, string) (Key, bool, error) {
	return Key{}, false, errors.New("store is down")
}

func TestAnswers500WhenTheStoreFails(t *testing.T) {
	settings, vector := acceptedVector(t, "protected-requests.json", PlatformPlayIntegrity)
	config := settings.config()
	config.OnEvent = func(_ context.Context, event Event) { t.Errorf("unexpected event %+v", event) }
	server := newVectorServer(t, config, vector)
	server.store = failingStore{}
	route := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("route was reached") })
	response := send(t, server.Protect(route), vector.Request)
	if response.StatusCode != http.StatusInternalServerError || response.Header.Get("WWW-Authenticate") != "" {
		t.Errorf("status is %d with headers %v", response.StatusCode, response.Header)
	}
}

func TestKeepsKeysForever(t *testing.T) {
	settings, vector := acceptedVector(t, "protected-requests.json", PlatformPlayIntegrity)
	vector.StoredKeys[0].AttestedAt = 0
	for maxKeyAge, status := range map[time.Duration]int{DefaultMaxKeyAge: 401, KeysNeverExpire: 200} {
		config := settings.config()
		config.MaxKeyAge = maxKeyAge
		server := newVectorServer(t, config, vector)
		route := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
		if response := send(t, server.Protect(route), vector.Request); response.StatusCode != status {
			t.Errorf("status is %d with a maximum age of %v", response.StatusCode, maxKeyAge)
		}
	}
}

func TestRefusesAnUnsafeConfig(t *testing.T) {
	valid := func() Config {
		return Config{
			Store:      NewMemoryStore(),
			AppAttest:  &AppAttestConfig{AppID: "ABCDE12345.com.example.app", Environment: EnvironmentDevelopment},
			DebugToken: testDebugToken,
		}
	}
	changes := map[string]func(*Config){
		"no store":                  func(c *Config) { c.Store = nil },
		"no platform":               func(c *Config) { c.AppAttest = nil },
		"malformed App ID":          func(c *Config) { c.AppAttest.AppID = "com.example.app" },
		"unknown environment":       func(c *Config) { c.AppAttest.Environment = "staging" },
		"short debug token":         func(c *Config) { c.DebugToken = "short" },
		"debug token in production": func(c *Config) { c.AppAttest.Environment = EnvironmentProduction },
		"negative key age":          func(c *Config) { c.MaxKeyAge = -time.Second },
		"empty Android config":      func(c *Config) { c.PlayIntegrity = &PlayIntegrityConfig{AllowUnrecognizedApps: true} },
	}
	if _, err := New(valid()); err != nil {
		t.Fatal(err)
	}
	for name, change := range changes {
		config := valid()
		change(&config)
		if _, err := New(config); err == nil {
			t.Errorf("accepted a config with %s", name)
		}
	}
}
