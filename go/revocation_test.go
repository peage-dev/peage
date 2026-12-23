package peage

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const revocationListBody = `{"entries":{"c0ffee":{"status":"REVOKED"}}}`

// fakeGoogle answers with body, or fails while it is empty.
type fakeGoogle struct {
	mutex     sync.Mutex
	body      string
	header    http.Header
	downloads int
}

func (g *fakeGoogle) roundTrip(*http.Request) (*http.Response, error) {
	time.Sleep(time.Millisecond)
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.downloads++
	if g.body == "" {
		return nil, errors.New("Google is unreachable")
	}
	return &http.Response{StatusCode: 200, Header: g.header, Body: io.NopCloser(strings.NewReader(g.body))}, nil
}

func (g *fakeGoogle) answer(body string) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.body = body
}

func (g *fakeGoogle) expectDownloads(t *testing.T, want int) {
	t.Helper()
	synctest.Wait()
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if g.downloads != want {
		t.Errorf("downloaded %d times, want %d", g.downloads, want)
	}
}

func newTestRevocationList(google *fakeGoogle) *googleRevocationList {
	list := newGoogleRevocationList(slog.New(slog.DiscardHandler))
	list.client.Transport = roundTripper(google.roundTrip)
	return list
}

func expectLoad(t *testing.T, list *googleRevocationList, succeeds bool) {
	t.Helper()
	revoked, err := list.load(t.Context())
	if (err == nil) != succeeds {
		t.Fatalf("load error is %v", err)
	}
	if _, isRevoked := revoked["c0ffee"]; isRevoked != succeeds {
		t.Errorf("revoked serial numbers are %v", revoked)
	}
}

func TestCachesTheRevocationList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		google := &fakeGoogle{
			body:   revocationListBody,
			header: http.Header{"Cache-Control": {"public, max-age=7200"}, "Age": {"3600"}},
		}
		list := newTestRevocationList(google)
		var loads sync.WaitGroup
		for range 5 {
			loads.Go(func() { expectLoad(t, list, true) })
		}
		loads.Wait()
		google.expectDownloads(t, 1)

		time.Sleep(59 * time.Minute)
		expectLoad(t, list, true)
		google.expectDownloads(t, 1)

		google.answer("")
		time.Sleep(2 * time.Minute)
		expectLoad(t, list, true)
		time.Sleep(time.Second)
		google.expectDownloads(t, 2)
		expectLoad(t, list, true)
		google.expectDownloads(t, 2)

		time.Sleep(24 * time.Hour)
		expectLoad(t, list, false)
		google.expectDownloads(t, 3)
	})
}

func TestRetriesTheRevocationListLaterAndLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		google := &fakeGoogle{}
		list := newTestRevocationList(google)
		expectLoad(t, list, false)
		expectLoad(t, list, false)
		google.expectDownloads(t, 1)
		time.Sleep(time.Second)
		expectLoad(t, list, false)
		google.expectDownloads(t, 2)
		time.Sleep(time.Second)
		expectLoad(t, list, false)
		google.expectDownloads(t, 2)
		google.answer(revocationListBody)
		time.Sleep(time.Second)
		expectLoad(t, list, true)
		google.expectDownloads(t, 3)
	})
}

func TestRefusesAMalformedRevocationList(t *testing.T) {
	for _, body := range []string{
		`[]`,
		`{}`,
		`{"entries":[]}`,
		`{"entries":{"c0ffee":{},"0C":{}}}`,
		`{"entries":{"-1":{}}}`,
		`{"entries":{"c0ffee":{}`,
	} {
		if _, err := parseRevocationList([]byte(body)); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestSignedRequestsUseTheLastRevocationList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var isUnavailable atomic.Bool
		load := func(context.Context) (map[string]struct{}, error) {
			time.Sleep(time.Second)
			if isUnavailable.Load() {
				return nil, errors.New("list is unavailable")
			}
			return map[string]struct{}{"c0ffee": {}}, nil
		}
		list := newRevocationList(load, slog.New(slog.DiscardHandler))
		if revoked := list.latest(t.Context()); len(revoked) != 1 {
			t.Errorf("did not wait for the first list: %v", revoked)
		}
		time.Sleep(time.Minute)
		isUnavailable.Store(true)
		if _, err := list.load(t.Context()); err == nil {
			t.Error("a registration used an old list")
		}
		if revoked := list.latest(t.Context()); len(revoked) != 1 {
			t.Errorf("forgot the last list: %v", revoked)
		}
		time.Sleep(time.Minute)
	})
}

func TestSignedRequestsPassWithoutARevocationList(t *testing.T) {
	unavailable := func(context.Context) (map[string]struct{}, error) {
		return nil, errors.New("list is unavailable")
	}
	settings, vector := acceptedVector(t, "protected-requests.json", PlatformPlayIntegrity)
	config := settings.config()
	config.PlayIntegrity.LoadRevokedSerialNumbers = unavailable
	server := newVectorServer(t, config, vector)
	route := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if response := send(t, server.Protect(route), vector.Request); response.StatusCode != http.StatusOK {
		t.Errorf("signed request got %d", response.StatusCode)
	}

	settings, vector = acceptedVector(t, "registrations.json", PlatformPlayIntegrity)
	config = settings.config()
	config.PlayIntegrity.LoadRevokedSerialNumbers = unavailable
	server = newVectorServer(t, config, vector)
	if response := send(t, server.SolveHandler(), vector.Request); response.StatusCode != http.StatusInternalServerError {
		t.Errorf("registration got %d", response.StatusCode)
	}
}
