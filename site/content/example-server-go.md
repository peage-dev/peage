```go
import peage "github.com/peage-dev/peage/go"

server, err := peage.New(peage.Config{
	AppAttest: &peage.AppAttestConfig{AppID: "ABCDE12345.com.example.app"},
	PlayIntegrity: &peage.PlayIntegrityConfig{
		PackageName:     "com.example.app",
		DecryptionKey:   "<base64 key from Play Console>",
		VerificationKey: "<base64 key from Play Console>",
	},
	Store: peage.NewMemoryStore(), // redisstore.New(client) in production
})
if err != nil {
	log.Fatal(err)
}

mux := http.NewServeMux()
mux.Handle("/peage/", server.RegistrationHandler())
mux.Handle("GET /api/hello", server.Protect(helloHandler))
```
