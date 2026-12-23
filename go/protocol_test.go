package peage

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRefusesBase64URLWithLineBreaks(t *testing.T) {
	if _, err := decodeUnpaddedBase64URL("AAAA"); err != nil {
		t.Fatal(err)
	}
	for _, encoded := range []string{"AA\nAA", "AAAA\r\n", "AAA=", "AA+A"} {
		if _, err := decodeUnpaddedBase64URL(encoded); err == nil {
			t.Errorf("accepted %q", encoded)
		}
	}
}

func TestRefusesRequestsThatCannotBeSigned(t *testing.T) {
	_, vector := acceptedVector(t, "protected-requests.json", PlatformPlayIntegrity)
	server := newDebugServer(t)
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Method = "get" },
		func(r *http.Request) { r.RequestURI = "/a\nb" },
	} {
		request := httptest.NewRequest("GET", "/orders", nil)
		for name, value := range vector.Request.Headers {
			request.Header.Set(name, value)
		}
		change(request)
		response := serveRequest(server.Protect(http.NotFoundHandler()), request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("%s %q got %d", request.Method, request.RequestURI, response.Code)
		}
	}
}
