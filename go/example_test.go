package peage_test

import (
	"fmt"
	"log"
	"net/http"

	peage "github.com/peage-dev/peage/go"
)

func Example() {
	server, err := peage.New(peage.Config{
		AppAttest: &peage.AppAttestConfig{AppID: "ABCDE12345.com.example.app"},
		Store:     peage.NewMemoryStore(), // redisstore.New(client) in production
	})
	if err != nil {
		log.Fatal(err)
	}
	hello := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, _ := peage.FromContext(r.Context())
		fmt.Fprintf(w, "hello, %s", request.KeyID)
	})

	mux := http.NewServeMux()
	mux.Handle("/peage/", server.RegistrationHandler())
	mux.Handle("GET /api/hello", server.Protect(hello))
	log.Fatal(http.ListenAndServe(":3000", mux))
}
