package peage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

const registrationMaxBodyBytes = 128 << 10

var (
	absoluteForm     = regexp.MustCompile(`(?s)^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)(.*)$`)
	httpHostWithPort = regexp.MustCompile(`^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]+)?$`)
)

type contextKey struct{}

// FromContext returns the request Protect verified, from the context of the
// request it passes on. It returns false when Protect did not run.
func FromContext(ctx context.Context) (VerifiedRequest, bool) {
	verified, ok := ctx.Value(contextKey{}).(VerifiedRequest)
	return verified, ok
}

// RegistrationHandler serves ChallengeHandler at POST ChallengePath and
// SolveHandler at POST SolvePath.
func (s *Server) RegistrationHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST "+ChallengePath, s.ChallengeHandler())
	mux.Handle("POST "+SolvePath, s.SolveHandler())
	return mux
}

// ChallengeHandler issues a challenge. RegistrationHandler serves it at the
// default path; use it directly to choose another one.
func (s *Server) ChallengeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		challenge, err := s.handleChallenge(w, r)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// This only fails when the client is gone.
		_ = json.NewEncoder(w).Encode(map[string]string{"challenge": challenge})
	})
}

func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) (string, error) {
	body, err := readRegistrationBody(w, r)
	if err != nil {
		return "", err
	}
	platform, err := body.text("platform")
	if err != nil {
		return "", refuseBecause(CodeRequestMalformed, err)
	}
	return s.createChallenge(r.Context(), Platform(platform))
}

// SolveHandler registers a key. RegistrationHandler serves it at the default
// path; use it directly to choose another one.
func (s *Server) SolveHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, err := readRegistration(w, r)
		if err == nil {
			err = s.register(r.Context(), request)
		}
		s.reportRegistration(r.Context(), request, err)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func (s *Server) reportRegistration(ctx context.Context, request registration, err error) {
	event := Event{Type: EventRegistrationAccepted, KeyID: request.keyID, Platform: request.platform}
	if err != nil {
		event.Type = EventRegistrationRejected
	}
	s.report(ctx, event, err)
}

// report emits the event, unless the server failed to check the request.
func (s *Server) report(ctx context.Context, event Event, err error) {
	if err != nil {
		var refused *refusal
		if !errors.As(err, &refused) {
			return
		}
		event = withRefusal(event, refused)
	}
	s.emit(ctx, event)
}

// withRefusal also clears what the client claims when it isn't well-formed.
func withRefusal(event Event, refused *refusal) Event {
	event.Code = refused.code
	event.Err = refused.err
	if !isCanonicalKeyID(event.KeyID) {
		event.KeyID = ""
	}
	if event.Platform != PlatformAppAttest && event.Platform != PlatformPlayIntegrity {
		event.Platform = ""
	}
	return event
}

func readRegistration(w http.ResponseWriter, r *http.Request) (registration, error) {
	body, err := readRegistrationBody(w, r)
	if err != nil {
		return registration{}, err
	}
	var fields [4]string
	for i, name := range []string{"platform", "challenge", "keyId", "proof"} {
		if fields[i], err = body.text(name); err != nil {
			return registration{}, refuseBecause(CodeRequestMalformed, err)
		}
	}
	request := registration{platform: Platform(fields[0]), challenge: fields[1], keyID: fields[2]}
	if request.proof, err = decodeUnpaddedBase64URL(fields[3]); err != nil {
		return request, refuse(CodeRequestMalformed, "proof is not unpadded base64url")
	}
	return request, nil
}

func readRegistrationBody(w http.ResponseWriter, r *http.Request) (jsonObject, error) {
	if contentCodingOf(r) != "identity" {
		return nil, refuse(CodeEncodingUnsupported, "registration bodies must not be compressed")
	}
	body, err := readBounded(http.MaxBytesReader(w, r.Body, registrationMaxBodyBytes))
	if err != nil {
		return nil, err
	}
	object, err := parseJSONObject(body)
	if err != nil {
		return nil, refuseBecause(CodeRequestMalformed, err)
	}
	return object, nil
}

// Protect passes on only the requests signed by a registered key. It reads the
// whole body, up to Config.MaxBodyBytes, and gives next the verified bytes with
// their compression removed. FromContext returns the verified request.
//
// Mount it before anything that reads the body. It verifies r.RequestURI, which
// only a server sets: in tests, use httptest.NewRequest, not http.NewRequest.
func (s *Server) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verified, body, err := s.verifyHTTPRequest(w, r)
		s.reportRequest(r, verified, err)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		next.ServeHTTP(w, verifiedHTTPRequest(r, verified, body))
	})
}

func (s *Server) reportRequest(r *http.Request, verified VerifiedRequest, err error) {
	event := Event{
		Type:     EventRequestVerified,
		KeyID:    verified.KeyID,
		Platform: verified.Platform,
		Debug:    verified.Debug,
	}
	if err != nil {
		event.Type = EventRequestRejected
		event.KeyID = r.Header.Get(headerKeyID)
	}
	s.report(r.Context(), event, err)
}

func (s *Server) verifyHTTPRequest(w http.ResponseWriter, r *http.Request) (VerifiedRequest, []byte, error) {
	readBody := func() ([]byte, error) { return readDecodedBody(w, r, s.maxBodyBytes) }
	if debugToken := headerValue(r, headerDebugToken); s.debugToken != "" && debugToken != "" {
		return s.verifyDebugRequest(r, debugToken, readBody)
	}

	keyID, encodedAssertion := headerValue(r, headerKeyID), headerValue(r, headerAssertion)
	if keyID == "" || encodedAssertion == "" {
		return VerifiedRequest{}, nil, refuse(CodeCredentialsMissing, "keyId or assertion header is missing")
	}
	assertion, err := decodeUnpaddedBase64URL(encodedAssertion)
	if err != nil {
		return VerifiedRequest{}, nil, refuse(CodeRequestMalformed, "assertion is not unpadded base64url")
	}
	path, err := originFormOf(r.RequestURI)
	if err != nil {
		return VerifiedRequest{}, nil, err
	}
	return s.verifyRequest(r.Context(), signedRequest{
		keyID:     keyID,
		assertion: assertion,
		method:    r.Method,
		path:      path,
		readBody:  readBody,
	})
}

func (s *Server) verifyDebugRequest(
	r *http.Request,
	debugToken string,
	readBody func() ([]byte, error),
) (VerifiedRequest, []byte, error) {
	if _, err := originFormOf(r.RequestURI); err != nil {
		return VerifiedRequest{}, nil, err
	}
	if err := s.checkDebugToken(debugToken); err != nil {
		return VerifiedRequest{}, nil, err
	}
	body, err := readBody()
	if err != nil {
		return VerifiedRequest{}, nil, err
	}
	return VerifiedRequest{Debug: true}, body, nil
}

func verifiedHTTPRequest(r *http.Request, verified VerifiedRequest, body []byte) *http.Request {
	r = r.WithContext(context.WithValue(r.Context(), contextKey{}, verified))
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.TransferEncoding = nil
	r.Header = r.Header.Clone()
	r.Header.Del("Content-Encoding")
	if r.Header.Get("Content-Length") != "" {
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
	return r
}

// originFormOf reduces a request-target with a full URL to its path and query.
func originFormOf(target string) (string, error) {
	match := absoluteForm.FindStringSubmatch(target)
	if match == nil {
		return target, nil
	}
	scheme, authority, pathAndQuery := strings.ToLower(match[1]), match[2], match[3]
	if (scheme != "http" && scheme != "https") || !httpHostWithPort.MatchString(authority) {
		return "", refuse(CodeRequestMalformed, "request-target is not an accepted URL")
	}
	if pathAndQuery == "" || strings.HasPrefix(pathAndQuery, "?") {
		return "/" + pathAndQuery, nil
	}
	return pathAndQuery, nil
}

// headerValue joins repeated headers, so that a duplicate is never ignored.
func headerValue(r *http.Request, name string) string {
	return strings.Join(r.Header.Values(name), ", ")
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var refused *refusal
	if !errors.As(err, &refused) {
		clientLeft := errors.Is(r.Context().Err(), context.Canceled)
		if !clientLeft {
			s.logger.ErrorContext(r.Context(), "peage: could not check a request", "error", err)
		}
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	status := refused.status()
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", refused.wwwAuthenticate())
	}
	w.WriteHeader(status)
}
