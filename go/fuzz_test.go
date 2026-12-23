package peage

import "testing"

func FuzzDecodeCBOR(f *testing.F) {
	f.Add([]byte("\xa2\x61a\x41\x01\x61b\x82\x01\xf5"))
	f.Fuzz(func(_ *testing.T, encoded []byte) {
		decodeCBOR(encoded)
	})
}

func FuzzParseKeyDescription(f *testing.F) {
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(_ *testing.T, encoded []byte) {
		if description, err := parseKeyDescription(encoded); err == nil {
			description.check("", "")
		}
	})
}
