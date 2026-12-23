package peage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	googleRevocationListURL = "https://android.googleapis.com/attestation/status"

	revocationTimeout          = 10 * time.Second
	revocationMaxBytes         = 32 << 20
	revocationDefaultFreshness = time.Hour
	revocationMinFreshness     = 5 * time.Minute
	revocationMaxFreshness     = 7 * 24 * time.Hour
	revocationMaxStaleness     = 24 * time.Hour
	revocationFirstRetryDelay  = time.Second
	revocationMaxRetryDelay    = 5 * time.Minute
)

var (
	serialNumberPattern = regexp.MustCompile(`^[a-f1-9][a-f0-9]*$`)
	maxAgePattern       = regexp.MustCompile(`max-age=(\d+)`)
)

func checkNotRevoked(serialNumbers []string, revoked map[string]struct{}) error {
	for _, serialNumber := range serialNumbers {
		if _, isRevoked := revoked[serialNumber]; isRevoked {
			return errors.New("key attestation chain contains a revoked certificate")
		}
	}
	return nil
}

// revocationList remembers the last list that loaded. Registrations need a
// current one; signed requests make do with the last one, however old.
type revocationList struct {
	loadCurrent func(context.Context) (map[string]struct{}, error)
	logger      *slog.Logger
	firstLoad   chan struct{}

	mutex     sync.Mutex
	last      map[string]struct{}
	isLoading bool
	hasWarned bool
}

func newRevocationList(
	load func(context.Context) (map[string]struct{}, error),
	logger *slog.Logger,
) *revocationList {
	list := &revocationList{
		loadCurrent: load,
		logger:      logger,
		firstLoad:   make(chan struct{}),
		isLoading:   true,
	}
	go func() {
		defer close(list.firstLoad)
		list.refresh()
	}()
	return list
}

func (l *revocationList) load(ctx context.Context) (map[string]struct{}, error) {
	revoked, err := l.loadCurrent(ctx)
	if err != nil {
		return nil, fmt.Errorf("key attestation revocation list is unavailable: %w", err)
	}
	l.remember(revoked)
	return revoked, nil
}

func (l *revocationList) remember(revoked map[string]struct{}) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	l.last = revoked
	l.hasWarned = false
}

// latest returns nil when no list ever loaded: nothing is then known to be
// revoked.
func (l *revocationList) latest(ctx context.Context) map[string]struct{} {
	select {
	case <-l.firstLoad:
	case <-ctx.Done():
	}

	l.mutex.Lock()
	defer l.mutex.Unlock()
	if !l.isLoading {
		l.isLoading = true
		go l.refresh() //nolint:gosec // it must outlive the request
	}
	return l.last
}

func (l *revocationList) refresh() {
	ctx, cancel := context.WithTimeout(context.Background(), revocationTimeout)
	defer cancel()
	_, err := l.load(ctx)

	l.mutex.Lock()
	defer l.mutex.Unlock()
	l.isLoading = false
	if err != nil && !l.hasWarned {
		l.hasWarned = true
		l.logger.Warn("peage: signed Android requests use an old revocation list, or none", "error", err)
	}
}

// googleRevocationList downloads Google's list and caches it.
type googleRevocationList struct {
	client *http.Client
	logger *slog.Logger
	now    func() time.Time

	mutex      sync.Mutex
	current    *downloadedList
	download   *download
	lastError  error
	retryAt    time.Time
	retryDelay time.Duration
}

type downloadedList struct {
	serialNumbers map[string]struct{}
	freshUntil    time.Time
}

type download struct {
	done chan struct{}
	list *downloadedList
	err  error
}

func newGoogleRevocationList(logger *slog.Logger) *googleRevocationList {
	client := &http.Client{Timeout: revocationTimeout}
	return &googleRevocationList{client: client, logger: logger, now: time.Now}
}

func (g *googleRevocationList) load(ctx context.Context) (map[string]struct{}, error) {
	g.mutex.Lock()
	now := g.now()
	if g.current != nil && !now.After(g.current.freshUntil.Add(revocationMaxStaleness)) {
		defer g.mutex.Unlock()
		if now.After(g.current.freshUntil) {
			// When it is too early to retry, the current list still does.
			_, _ = g.startDownload(now)
		}
		return g.current.serialNumbers, nil
	}
	pending, err := g.startDownload(now)
	g.mutex.Unlock()
	if err != nil {
		return nil, err
	}

	select {
	case <-pending.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if pending.err != nil {
		return nil, pending.err
	}
	return pending.list.serialNumbers, nil
}

// startDownload joins the download in progress, if any. It fails while it is too
// early to retry. The caller holds the mutex.
func (g *googleRevocationList) startDownload(now time.Time) (*download, error) {
	if g.download != nil {
		return g.download, nil
	}
	if now.Before(g.retryAt) {
		return nil, g.lastError
	}
	pending := &download{done: make(chan struct{})}
	g.download = pending
	go g.runDownload(pending)
	return pending, nil
}

func (g *googleRevocationList) runDownload(pending *download) {
	defer close(pending.done)
	pending.list, pending.err = g.fetch()

	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.download = nil
	if pending.err != nil {
		g.lastError = pending.err
		g.retryDelay = g.nextRetryDelay()
		g.retryAt = g.now().Add(g.retryDelay)
		if g.current != nil {
			g.logger.Warn("peage: could not refresh the key attestation revocation list", "error", pending.err)
		}
		return
	}
	g.current = pending.list
	g.retryDelay = 0
	g.retryAt = time.Time{}
}

func (g *googleRevocationList) nextRetryDelay() time.Duration {
	if g.current != nil {
		return revocationMaxRetryDelay
	}
	return min(max(g.retryDelay*2, revocationFirstRetryDelay), revocationMaxRetryDelay)
}

func (g *googleRevocationList) fetch() (*downloadedList, error) {
	response, err := g.client.Get(googleRevocationListURL)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("revocation list request failed with status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, revocationMaxBytes))
	if err != nil {
		return nil, err
	}
	serialNumbers, err := parseRevocationList(body)
	if err != nil {
		return nil, err
	}
	return &downloadedList{
		serialNumbers: serialNumbers,
		freshUntil:    g.now().Add(freshnessOf(response.Header)),
	}, nil
}

// parseRevocationList refuses the whole list when one entry is malformed:
// skipping it could let a revoked certificate through.
func parseRevocationList(body []byte) (map[string]struct{}, error) {
	list, err := parseJSONObject(body)
	if err != nil {
		return nil, err
	}
	entries, err := list.object("entries")
	if err != nil {
		return nil, err
	}
	serialNumbers := make(map[string]struct{}, len(entries))
	for serialNumber := range entries {
		if !serialNumberPattern.MatchString(serialNumber) {
			return nil, fmt.Errorf("revocation list has a malformed serial number %q", serialNumber)
		}
		serialNumbers[serialNumber] = struct{}{}
	}
	return serialNumbers, nil
}

func freshnessOf(header http.Header) time.Duration {
	match := maxAgePattern.FindStringSubmatch(header.Get("Cache-Control"))
	if match == nil {
		return revocationDefaultFreshness
	}
	maxAge, err := strconv.ParseInt(match[1], 10, 32)
	if err != nil {
		return revocationMaxFreshness
	}
	age, err := strconv.ParseInt(header.Get("Age"), 10, 32)
	if err != nil {
		age = 0
	}
	remaining := time.Duration(maxAge-age) * time.Second
	return min(max(remaining, revocationMinFreshness), revocationMaxFreshness)
}
