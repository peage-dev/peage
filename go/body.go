package peage

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strings"
)

// contentCodingOf tells an empty header, which is refused, from an absent one.
func contentCodingOf(r *http.Request) string {
	if _, present := r.Header["Content-Encoding"]; !present {
		return "identity"
	}
	return strings.ToLower(headerValue(r, "Content-Encoding"))
}

func readBounded(body io.Reader) ([]byte, error) {
	content, err := io.ReadAll(body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, refuse(CodeBodyTooLarge, "body is over the limit")
	}
	if err != nil {
		return nil, refuseBecause(CodeRequestMalformed, err)
	}
	return content, nil
}

func readDecodedBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, error) {
	var decompress func(body []byte, maxBytes int64) ([]byte, error)
	switch contentCodingOf(r) {
	case "identity":
	case "gzip":
		decompress = gunzip
	case "deflate":
		decompress = inflate
	default:
		return nil, refuse(CodeEncodingUnsupported, "Content-Encoding is not supported")
	}

	body, err := readBounded(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil || len(body) == 0 || decompress == nil {
		return body, err
	}
	return decompress(body, maxBytes)
}

func gunzip(body []byte, maxBytes int64) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, refuseBecause(CodeRequestMalformed, err)
	}
	return readDecompressed(reader, maxBytes)
}

func inflate(body []byte, maxBytes int64) ([]byte, error) {
	compressed := bytes.NewReader(body)
	reader, err := zlib.NewReader(compressed)
	if err != nil {
		return nil, refuseBecause(CodeRequestMalformed, err)
	}
	decoded, err := readDecompressed(reader, maxBytes)
	if err != nil {
		return nil, err
	}
	// gzip.Reader fails on trailing bytes, but zlib's leaves them unread.
	if compressed.Len() > 0 {
		return nil, refuse(CodeRequestMalformed, "body has extra bytes after its compressed data")
	}
	return decoded, nil
}

func readDecompressed(reader io.Reader, maxBytes int64) ([]byte, error) {
	var decoded bytes.Buffer
	_, err := io.CopyN(&decoded, reader, maxBytes)
	if errors.Is(err, io.EOF) {
		return decoded.Bytes(), nil
	}
	if err != nil {
		return nil, refuseBecause(CodeRequestMalformed, err)
	}
	return decoded.Bytes(), checkFullyRead(reader)
}

// checkFullyRead reads past the limit: the end of the data also verifies its
// checksum.
func checkFullyRead(reader io.Reader) error {
	count, err := io.ReadFull(reader, make([]byte, 1))
	if count > 0 {
		return refuse(CodeBodyTooLarge, "decompressed body is over the limit")
	}
	if !errors.Is(err, io.EOF) {
		return refuseBecause(CodeRequestMalformed, err)
	}
	return nil
}
