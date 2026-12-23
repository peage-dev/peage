package redisstore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"time"

	peage "github.com/peage-dev/peage/go"
)

// The key record is a JSON array, without its trailing null fields:
// [version, platform, appId, environment, publicKey, attestedAt, expiresAt, serialNumbers]
const (
	keyFormatVersion = 1

	keyMinFields = 6
	keyMaxFields = 8
)

// Stored by index: the order is part of the format.
var (
	platforms    = []peage.Platform{peage.PlatformAppAttest, peage.PlatformPlayIntegrity}
	environments = []peage.Environment{peage.EnvironmentProduction, peage.EnvironmentDevelopment}
)

type challengeRecord struct {
	Value     string         `json:"value"`
	Platform  peage.Platform `json:"platform"`
	ExpiresAt int64          `json:"expiresAt"`
}

func encodeChallenge(challenge peage.Challenge) ([]byte, error) {
	return encodeJSON(challengeRecord{
		Value:     challenge.Value,
		Platform:  challenge.Platform,
		ExpiresAt: challenge.ExpiresAt.UnixMilli(),
	})
}

func decodeChallenge(record []byte) (peage.Challenge, bool) {
	var fields map[string]any
	if err := json.Unmarshal(record, &fields); err != nil {
		return peage.Challenge{}, false
	}
	value, isText := fields["value"].(string)
	platform, isPlatformText := fields["platform"].(string)
	expiresAt, isNumber := fields["expiresAt"].(float64)
	if !isText || !isPlatformText || !isNumber || !slices.Contains(platforms, peage.Platform(platform)) {
		return peage.Challenge{}, false
	}
	return peage.Challenge{
		Value:     value,
		Platform:  peage.Platform(platform),
		ExpiresAt: time.UnixMilli(int64(expiresAt)),
	}, true
}

func encodeKey(key peage.Key) ([]byte, error) {
	publicKey, err := compressPublicKey(key.PublicKey)
	if err != nil {
		return nil, err
	}
	fields := []any{
		keyFormatVersion,
		slices.Index(platforms, key.Platform),
		key.AppID,
		slices.Index(environments, key.Environment),
		publicKey,
		key.AttestedAt.UnixMilli(),
	}
	hasSerialNumbers := key.AttestationCertificateSerialNumbers != nil
	if !key.ExpiresAt.IsZero() {
		fields = append(fields, key.ExpiresAt.UnixMilli())
	} else if hasSerialNumbers {
		fields = append(fields, nil)
	}
	if hasSerialNumbers {
		serialNumbers, err := convertAll(key.AttestationCertificateSerialNumbers, encodeSerialNumber)
		if err != nil {
			return nil, err
		}
		fields = append(fields, serialNumbers)
	}
	return encodeJSON(fields)
}

// encodeJSON writes &, < and > as they are, like JSON.stringify.
func encodeJSON(value any) ([]byte, error) {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(encoded.Bytes(), []byte("\n")), nil
}

func decodeKey(id string, record []byte) (peage.Key, bool) {
	var fields []any
	if err := json.Unmarshal(record, &fields); err != nil {
		return peage.Key{}, false
	}
	key, err := keyOf(id, fields)
	return key, err == nil
}

func keyOf(id string, fields []any) (peage.Key, error) {
	if len(fields) < keyMinFields || len(fields) > keyMaxFields || fields[0] != float64(keyFormatVersion) {
		return peage.Key{}, errors.New("key record has another format")
	}
	fields = append(fields, make([]any, keyMaxFields-len(fields))...)

	key := peage.Key{ID: id}
	var err error
	if key.Platform, err = itemAt(platforms, fields[1]); err != nil {
		return peage.Key{}, err
	}
	if key.AppID, err = textOf(fields[2]); err != nil {
		return peage.Key{}, err
	}
	if key.Environment, err = itemAt(environments, fields[3]); err != nil {
		return peage.Key{}, err
	}
	if key.PublicKey, err = decompressPublicKey(fields[4]); err != nil {
		return peage.Key{}, err
	}
	if key.AttestedAt, err = timeOf(fields[5]); err != nil {
		return peage.Key{}, err
	}
	if fields[6] != nil {
		if key.ExpiresAt, err = timeOf(fields[6]); err != nil {
			return peage.Key{}, err
		}
	}
	if fields[7] != nil {
		if key.AttestationCertificateSerialNumbers, err = serialNumbersOf(fields[7]); err != nil {
			return peage.Key{}, err
		}
	}
	return key, nil
}

func itemAt[T any](items []T, field any) (T, error) {
	for index, item := range items {
		if field == float64(index) {
			return item, nil
		}
	}
	var none T
	return none, errors.New("key record has an unknown platform or environment")
}

func textOf(field any) (string, error) {
	text, ok := field.(string)
	if !ok {
		return "", errors.New("key record field is not a string")
	}
	return text, nil
}

func timeOf(field any) (time.Time, error) {
	milliseconds, ok := field.(float64)
	if !ok {
		return time.Time{}, errors.New("key record time is not a number")
	}
	return time.UnixMilli(int64(milliseconds)), nil
}

func serialNumbersOf(field any) ([]string, error) {
	items, ok := field.([]any)
	if !ok {
		return nil, errors.New("key record serial numbers are not a list")
	}
	return convertAll(items, decodeSerialNumber)
}

func convertAll[From, To any](items []From, convert func(From) (To, error)) ([]To, error) {
	converted := make([]To, len(items))
	for i, item := range items {
		var err error
		if converted[i], err = convert(item); err != nil {
			return nil, err
		}
	}
	return converted, nil
}

// encodeSerialNumber stores hex, e.g. 7fff, as the unpadded base64 of its bytes.
func encodeSerialNumber(serialNumber string) (string, error) {
	if len(serialNumber)%2 != 0 {
		serialNumber = "0" + serialNumber
	}
	decoded, err := hex.DecodeString(serialNumber)
	return base64.RawStdEncoding.EncodeToString(decoded), err
}

func decodeSerialNumber(field any) (string, error) {
	encoded, err := textOf(field)
	if err != nil {
		return "", err
	}
	decoded, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	if len(decoded) == 0 {
		return "", errors.New("key record has an empty serial number")
	}
	return new(big.Int).SetBytes(decoded).Text(16), nil
}

// compressPublicKey returns the 33-byte compressed point of an SPKI, in base64.
func compressPublicKey(spki []byte) (string, error) {
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return "", err
	}
	publicKey, ok := parsed.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve != elliptic.P256() {
		return "", errors.New("public key is not P-256")
	}
	point, err := publicKey.Bytes()
	if err != nil {
		return "", err
	}
	x, y := point[1:33], point[33:]
	isOdd := y[len(y)-1] & 1
	return base64.StdEncoding.EncodeToString(append([]byte{2 + isOdd}, x...)), nil
}

func decompressPublicKey(field any) ([]byte, error) {
	encoded, err := textOf(field)
	if err != nil {
		return nil, err
	}
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	x, y := elliptic.UnmarshalCompressed(elliptic.P256(), compressed)
	if x == nil {
		return nil, errors.New("key record public key is not a P-256 point")
	}
	point := make([]byte, 65)
	point[0] = 4
	x.FillBytes(point[1:33])
	y.FillBytes(point[33:])
	publicKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(publicKey)
}
