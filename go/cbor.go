package peage

import (
	"encoding/binary"
	"errors"
	"unicode/utf8"
)

const cborMaxDepth = 16

const (
	cborUnsigned = iota
	cborNegative
	cborBytes
	cborText
	cborArray
	cborMap
	cborTag
	cborSimple
)

var errCBORTruncated = errors.New("CBOR ends too early")

// cborTextMap is a map whose keys are all text.
type cborTextMap map[string]any

// cborOther stands for a value the server never reads: a number, a tagged
// value, a map with other keys than text, and so on.
type cborOther struct{}

// decodeCBOR decodes one item strictly: definite lengths, shortest integers and
// lengths, no repeated keys, nothing after the item. It returns a []byte,
// string, []any, cborTextMap or cborOther.
func decodeCBOR(data []byte) (any, error) {
	decoder := cborDecoder{rest: data}
	value, err := decoder.value(0)
	if err != nil {
		return nil, err
	}
	if len(decoder.rest) > 0 {
		return nil, errors.New("CBOR has extra bytes after its first item")
	}
	return value, nil
}

type cborDecoder struct {
	rest []byte
}

func (d *cborDecoder) take(count uint64) ([]byte, error) {
	if count > uint64(len(d.rest)) {
		return nil, errCBORTruncated
	}
	taken := d.rest[:count]
	d.rest = d.rest[count:]
	return taken, nil
}

func (d *cborDecoder) value(depth int) (any, error) {
	if depth > cborMaxDepth {
		return nil, errors.New("CBOR is nested too deeply")
	}
	initial, err := d.take(1)
	if err != nil {
		return nil, err
	}
	major, info := initial[0]>>5, initial[0]&0x1f
	if major == cborSimple {
		return d.simple(info)
	}
	argument, err := d.argument(info)
	if err != nil {
		return nil, err
	}

	switch major {
	case cborBytes:
		return d.take(argument)
	case cborText:
		return d.text(argument)
	case cborArray:
		return d.array(argument, depth)
	case cborMap:
		return d.mapping(argument, depth)
	case cborTag:
		_, err := d.value(depth + 1)
		return cborOther{}, err
	default:
		return cborOther{}, nil
	}
}

// argument reads the integer or length that follows the initial byte.
func (d *cborDecoder) argument(info byte) (uint64, error) {
	if info < 24 {
		return uint64(info), nil
	}
	if info > 27 {
		return 0, errors.New("CBOR has an indefinite or reserved length")
	}
	size := uint64(1) << (info - 24)
	encoded, err := d.take(size)
	if err != nil {
		return 0, err
	}
	var padded [8]byte
	copy(padded[8-size:], encoded)
	argument := binary.BigEndian.Uint64(padded[:])

	smallest := uint64(24)
	if size > 1 {
		smallest = 1 << (size * 4)
	}
	if argument < smallest {
		return 0, errors.New("CBOR integer is not in its shortest form")
	}
	return argument, nil
}

// simple reads true, false, null, floats and the like, none of which matter.
func (d *cborDecoder) simple(info byte) (any, error) {
	switch {
	case info < 24:
		return cborOther{}, nil
	case info >= 25 && info <= 27:
		_, err := d.take(1 << (info - 24))
		return cborOther{}, err
	default:
		return nil, errors.New("CBOR has an unsupported simple value")
	}
}

func (d *cborDecoder) text(length uint64) (string, error) {
	encoded, err := d.take(length)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(encoded) {
		return "", errors.New("CBOR text is not UTF-8")
	}
	return string(encoded), nil
}

func (d *cborDecoder) array(length uint64, depth int) ([]any, error) {
	var items []any
	for range length {
		item, err := d.value(depth + 1)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func (d *cborDecoder) mapping(length uint64, depth int) (any, error) {
	entries := cborTextMap{}
	// A key has one encoding, so equal keys have equal bytes.
	seen := map[string]struct{}{}
	for range length {
		beforeKey := d.rest
		key, err := d.value(depth + 1)
		if err != nil {
			return nil, err
		}
		encodedKey := string(beforeKey[:len(beforeKey)-len(d.rest)])
		if _, repeated := seen[encodedKey]; repeated {
			return nil, errors.New("CBOR map repeats a key")
		}
		seen[encodedKey] = struct{}{}

		value, err := d.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if text, ok := key.(string); ok {
			entries[text] = value
		}
	}
	if len(entries) != len(seen) {
		return cborOther{}, nil
	}
	return entries, nil
}
