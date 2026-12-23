package peage

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"
	"time"
)

const vectorsDirectory = "../tests/conformance/vectors/"

type vectorFile struct {
	Servers map[string]vectorServer
	Vectors []httpVector
}

type vectorServer struct {
	AppAttest *struct {
		AppID       string
		Environment Environment
	}
	PlayIntegrity *struct {
		PackageName           string
		DecryptionKey         string
		VerificationKey       string
		AllowUnrecognizedApps bool
		TrustedRoots          []string
		RevokedSerialNumbers  []string
	}
	DebugToken       string
	MaxKeyAgeSeconds int64
	MaxBodyBytes     int64
}

type vectorKey struct {
	KeyID                               string
	Platform                            Platform
	AppID                               string
	Environment                         Environment
	PublicKey                           []byte
	AttestedAt                          int64
	ExpiresAt                           int64
	AttestationCertificateSerialNumbers []string
}

type httpVector struct {
	Description      string
	Server           string
	Now              int64
	StoredChallenges []struct {
		Value     string
		Platform  Platform
		ExpiresAt int64
	}
	StoredKeys []vectorKey
	Request    vectorRequest
	Response   struct {
		Status          int
		WWWAuthenticate *string
	}
	RegisteredKey  *vectorKey
	ReferenceError string
}

type vectorRequest struct {
	Method     string
	Target     string
	Headers    map[string]string
	Body       string
	BodyBase64 []byte
}

func (r vectorRequest) body() []byte {
	if r.BodyBase64 != nil {
		return r.BodyBase64
	}
	return []byte(r.Body)
}

func (k vectorKey) key() Key {
	key := Key{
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

func (s vectorServer) config() Config {
	config := Config{
		Store:        NewMemoryStore(),
		DebugToken:   s.DebugToken,
		MaxKeyAge:    time.Duration(s.MaxKeyAgeSeconds) * time.Second,
		MaxBodyBytes: s.MaxBodyBytes,
		Logger:       slog.New(slog.DiscardHandler),
	}
	if s.AppAttest != nil {
		config.AppAttest = &AppAttestConfig{AppID: s.AppAttest.AppID, Environment: s.AppAttest.Environment}
	}
	if s.PlayIntegrity != nil {
		config.PlayIntegrity = s.playIntegrityConfig()
	}
	return config
}

func (s vectorServer) playIntegrityConfig() *PlayIntegrityConfig {
	config := &PlayIntegrityConfig{
		PackageName:           s.PlayIntegrity.PackageName,
		DecryptionKey:         s.PlayIntegrity.DecryptionKey,
		VerificationKey:       s.PlayIntegrity.VerificationKey,
		AllowUnrecognizedApps: s.PlayIntegrity.AllowUnrecognizedApps,
	}
	for _, root := range s.PlayIntegrity.TrustedRoots {
		config.KeyAttestationRoots = append(config.KeyAttestationRoots, mustParsePEM([]byte(root))...)
	}
	revoked := map[string]struct{}{}
	for _, serialNumber := range s.PlayIntegrity.RevokedSerialNumbers {
		revoked[serialNumber] = struct{}{}
	}
	config.LoadRevokedSerialNumbers = func(context.Context) (map[string]struct{}, error) {
		return revoked, nil
	}
	return config
}

func readVectors[T any](t *testing.T, name string) T {
	t.Helper()
	content, err := os.ReadFile(vectorsDirectory + name)
	if err != nil {
		t.Fatal(err)
	}
	var vectors T
	if err := json.Unmarshal(content, &vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

func findVector(t *testing.T, file vectorFile, matches func(httpVector) bool) httpVector {
	t.Helper()
	for _, vector := range file.Vectors {
		if matches(vector) {
			return vector
		}
	}
	t.Fatal("no such vector")
	return httpVector{}
}

func newVectorServer(t *testing.T, config Config, vector httpVector) *Server {
	t.Helper()
	server, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	server.now = func() time.Time { return time.UnixMilli(vector.Now) }
	store := config.Store.(*MemoryStore)
	for _, stored := range vector.StoredChallenges {
		// Not SaveChallenge, which deletes the challenges of the past.
		store.challenges[challengeID{stored.Value, stored.Platform}] = Challenge{
			Value:     stored.Value,
			Platform:  stored.Platform,
			ExpiresAt: time.UnixMilli(stored.ExpiresAt),
		}
	}
	for _, stored := range vector.StoredKeys {
		if err := store.SaveKey(t.Context(), stored.key()); err != nil {
			t.Fatal(err)
		}
	}
	return server
}

func vectorHandler(server *Server, route http.Handler) http.Handler {
	protected := server.Protect(route)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.RequestURI {
		case ChallengePath:
			server.ChallengeHandler().ServeHTTP(w, r)
		case SolvePath:
			server.SolveHandler().ServeHTTP(w, r)
		default:
			protected.ServeHTTP(w, r)
		}
	})
}

// send writes the target as it is, which http.Client would normalize.
func send(t *testing.T, handler http.Handler, request vectorRequest) *http.Response {
	t.Helper()
	var message bytes.Buffer
	fmt.Fprintf(&message, "%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n", request.Method, request.Target)
	fmt.Fprintf(&message, "Content-Length: %d\r\n", len(request.body()))
	for name, value := range request.Headers {
		fmt.Fprintf(&message, "%s: %s\r\n", name, value)
	}
	message.WriteString("\r\n")
	message.Write(request.body())
	return sendBytes(t, handler, message.Bytes())
}

func sendBytes(t *testing.T, handler http.Handler, message []byte) *http.Response {
	t.Helper()
	server := httptest.NewServer(handler)
	defer server.Close()
	connection, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := connection.Write(message); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response
}

func TestCanonicalRequestVectors(t *testing.T) {
	type vector struct {
		Description    string
		UnixSeconds    int64
		Method         string
		Path           string
		Body           string
		Bucket         int64
		CanonicalBytes string
		ClientDataHash string
	}
	for _, vector := range readVectors[[]vector](t, "canonical-requests.json") {
		t.Run(vector.Description, func(t *testing.T) {
			body, err := hex.DecodeString(vector.Body)
			if err != nil {
				t.Fatal(err)
			}
			if bucket := bucketOf(vector.UnixSeconds); bucket != vector.Bucket {
				t.Errorf("bucket is %d, want %d", bucket, vector.Bucket)
			}
			digest := sha256.Sum256(body)
			canonical := canonicalRequestBytes(vector.Bucket, vector.Method, vector.Path, digest)
			if encoded := hex.EncodeToString(canonical); encoded != vector.CanonicalBytes {
				t.Errorf("canonical bytes are %s, want %s", encoded, vector.CanonicalBytes)
			}
			hash := clientDataHash(vector.Bucket, vector.Method, vector.Path, digest)
			if encoded := hex.EncodeToString(hash); encoded != vector.ClientDataHash {
				t.Errorf("clientDataHash is %s, want %s", encoded, vector.ClientDataHash)
			}
		})
	}
}

func TestHTTPVectors(t *testing.T) {
	for _, name := range []string{"registrations.json", "protected-requests.json"} {
		file := readVectors[vectorFile](t, name)
		for _, vector := range file.Vectors {
			t.Run(name+"/"+vector.Description, func(t *testing.T) {
				checkVector(t, file.Servers[vector.Server], vector)
			})
		}
	}
}

func checkVector(t *testing.T, settings vectorServer, vector httpVector) {
	config := settings.config()
	var events []Event
	config.OnEvent = func(_ context.Context, event Event) { events = append(events, event) }
	server := newVectorServer(t, config, vector)
	route := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	response := send(t, vectorHandler(server, route), vector.Request)

	if response.StatusCode != vector.Response.Status {
		t.Errorf("status is %d, want %d", response.StatusCode, vector.Response.Status)
	}
	var wwwAuthenticate *string
	if values := response.Header.Values("WWW-Authenticate"); len(values) > 0 {
		wwwAuthenticate = &values[0]
	}
	if !reflect.DeepEqual(wwwAuthenticate, vector.Response.WWWAuthenticate) {
		t.Errorf("WWW-Authenticate is %q", response.Header.Values("WWW-Authenticate"))
	}
	if vector.RegisteredKey != nil {
		checkRegisteredKey(t, config.Store, vector.RegisteredKey.key())
	}
	for _, event := range events {
		if event.Err != nil {
			t.Logf("refused as %s with %q; the reference says %q", event.Code, event.Err, vector.ReferenceError)
		}
	}
	if len(events) != 1 && vector.Request.Target != ChallengePath {
		t.Errorf("got %d events, want 1", len(events))
	}
}

func checkRegisteredKey(t *testing.T, store Store, want Key) {
	t.Helper()
	got, found, err := store.LoadKey(t.Context(), want.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !found || !reflect.DeepEqual(got, want) {
		t.Errorf("registered key is %+v, want %+v", got, want)
	}
}

func decodeBase64URLForTest(t *testing.T, encoded string) []byte {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}
