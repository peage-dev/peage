// The Go version of examples/express, with the same routes and environment
// variables.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"

	peage "github.com/peage-dev/peage/go"
)

// Local device testing only: accepts Xcode builds on iOS and adb-installed
// debug builds on Android. Leave PEAGE_ENV unset in production.
var isDevelopment = os.Getenv("PEAGE_ENV") == "development"

func main() {
	server, err := peage.New(peage.Config{
		AppAttest:     appAttestFromEnv(),
		PlayIntegrity: playIntegrityFromEnv(),
		DebugToken:    os.Getenv("PEAGE_DEBUG_TOKEN"),
		// Use redisstore or your own store in a real deployment.
		Store:   peage.NewMemoryStore(),
		OnEvent: logEvent,
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/peage/", server.RegistrationHandler())
	mux.Handle("GET /api/hello", server.Protect(http.HandlerFunc(hello)))
	mux.Handle("POST /api/echo", server.Protect(http.HandlerFunc(echo)))

	port := cmp.Or(os.Getenv("PORT"), "3000")
	log.Printf("peage go example listening on http://localhost:%s", port)
	log.Fatal(http.ListenAndServe(":"+port, logRequests(mux)))
}

func appAttestFromEnv() *peage.AppAttestConfig {
	config := &peage.AppAttestConfig{
		AppID: cmp.Or(os.Getenv("PEAGE_APP_ID"), "ABCDE12345.dev.peage.example"),
	}
	if isDevelopment {
		config.Environment = peage.EnvironmentDevelopment
	}
	return config
}

// playIntegrityFromEnv enables Android once all three Play Console values are set.
func playIntegrityFromEnv() *peage.PlayIntegrityConfig {
	config := &peage.PlayIntegrityConfig{
		PackageName:           os.Getenv("PEAGE_ANDROID_PACKAGE"),
		DecryptionKey:         os.Getenv("PEAGE_PLAY_INTEGRITY_DECRYPTION_KEY"),
		VerificationKey:       os.Getenv("PEAGE_PLAY_INTEGRITY_VERIFICATION_KEY"),
		AllowUnrecognizedApps: isDevelopment,
	}
	if config.PackageName == "" || config.DecryptionKey == "" || config.VerificationKey == "" {
		return nil
	}
	return config
}

func logEvent(_ context.Context, event peage.Event) {
	if event.Err != nil {
		log.Printf("[peage] %s %s: %v", event.Type, event.Code, event.Err)
		return
	}
	log.Printf("[peage] %s", event.Type)
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s", r.Method, r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

func hello(w http.ResponseWriter, r *http.Request) {
	request, _ := peage.FromContext(r.Context())
	message := "hello, debug client"
	if !request.Debug {
		message = fmt.Sprintf("hello, %s device %s…", request.Platform, request.KeyID[:8])
	}
	writeJSON(w, map[string]string{"message": message})
}

func echo(w http.ResponseWriter, r *http.Request) {
	var received any
	if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
		http.Error(w, "the body is not JSON", http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"received": received})
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Print(err)
	}
}
