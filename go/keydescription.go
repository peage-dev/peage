package peage

import (
	"encoding/asn1"
	"errors"
)

// parseKeyDescription reads Android's KeyDescription:
// https://source.android.com/docs/security/features/keystore/attestation
func parseKeyDescription(der []byte) (*keyDescription, error) {
	var sequence asn1.RawValue
	if err := unmarshalExactly(der, &sequence); err != nil {
		return nil, err
	}
	fields, err := childrenOf(sequence, asn1.TagSequence)
	if err != nil {
		return nil, err
	}
	if len(fields) < 8 {
		return nil, errors.New("fields are missing")
	}

	var description keyDescription
	if description.attestationSecurityLevel, err = integerOf(fields[1]); err != nil {
		return nil, err
	}
	if description.keySecurityLevel, err = integerOf(fields[3]); err != nil {
		return nil, err
	}
	if description.challenge, err = octetsOf(fields[4]); err != nil {
		return nil, err
	}
	if err := description.readSoftwareEnforced(fields[6]); err != nil {
		return nil, err
	}
	if err := description.readHardwareEnforced(fields[7]); err != nil {
		return nil, err
	}
	return &description, nil
}

func (d *keyDescription) readSoftwareEnforced(list asn1.RawValue) error {
	return eachAuthorization(list, func(tag int, value asn1.RawValue) (err error) {
		if tag == tagAttestationApplicationID {
			d.application, err = parseAttestedApplication(value)
		}
		return err
	})
}

func (d *keyDescription) readHardwareEnforced(list asn1.RawValue) error {
	return eachAuthorization(list, func(tag int, value asn1.RawValue) (err error) {
		switch tag {
		case tagOrigin:
			var origin int
			origin, err = integerOf(value)
			d.origin = &origin
		case tagRootOfTrust:
			d.rootOfTrust, err = parseRootOfTrust(value)
		}
		return err
	})
}

// eachAuthorization visits the [tag] EXPLICIT entries the server reads.
func eachAuthorization(list asn1.RawValue, visit func(tag int, value asn1.RawValue) error) error {
	entries, err := childrenOf(list, asn1.TagSequence)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Class != asn1.ClassContextSpecific || !entry.IsCompound {
			return errors.New("authorization list has an untagged entry")
		}
		if entry.Tag != tagOrigin && entry.Tag != tagRootOfTrust && entry.Tag != tagAttestationApplicationID {
			continue
		}
		var value asn1.RawValue
		if err := unmarshalExactly(entry.Bytes, &value); err != nil {
			return err
		}
		if err := visit(entry.Tag, value); err != nil {
			return err
		}
	}
	return nil
}

func parseRootOfTrust(value asn1.RawValue) (*rootOfTrust, error) {
	fields, err := childrenOf(value, asn1.TagSequence)
	if err != nil {
		return nil, err
	}
	if len(fields) < 3 {
		return nil, errors.New("root of trust fields are missing")
	}
	deviceLocked, err := booleanOf(fields[1])
	if err != nil {
		return nil, err
	}
	bootState, err := integerOf(fields[2])
	if err != nil {
		return nil, err
	}
	return &rootOfTrust{deviceLocked: deviceLocked, bootState: bootState}, nil
}

// parseAttestedApplication reads an OCTET STRING that wraps
// SEQUENCE { SET OF SEQUENCE { packageName, version }, SET OF digest }.
func parseAttestedApplication(value asn1.RawValue) (*attestedApplication, error) {
	encoded, err := octetsOf(value)
	if err != nil {
		return nil, err
	}
	var sequence asn1.RawValue
	if err := unmarshalExactly(encoded, &sequence); err != nil {
		return nil, err
	}
	fields, err := childrenOf(sequence, asn1.TagSequence)
	if err != nil {
		return nil, err
	}
	if len(fields) < 2 {
		return nil, errors.New("application id fields are missing")
	}
	packages, err := childrenOf(fields[0], asn1.TagSet)
	if err != nil {
		return nil, err
	}
	digests, err := childrenOf(fields[1], asn1.TagSet)
	if err != nil {
		return nil, err
	}

	application := &attestedApplication{}
	for _, info := range packages {
		name, err := packageNameOf(info)
		if err != nil {
			return nil, err
		}
		application.packageNames = append(application.packageNames, name)
	}
	for _, digest := range digests {
		octets, err := octetsOf(digest)
		if err != nil {
			return nil, err
		}
		application.signerDigests = append(application.signerDigests, octets)
	}
	return application, nil
}

func packageNameOf(info asn1.RawValue) (string, error) {
	fields, err := childrenOf(info, asn1.TagSequence)
	if err != nil {
		return "", err
	}
	if len(fields) == 0 {
		return "", errors.New("package name is missing")
	}
	name, err := octetsOf(fields[0])
	return string(name), err
}

func unmarshalExactly(der []byte, value any) error {
	rest, err := asn1.Unmarshal(der, value)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return errors.New("ASN.1 value is followed by extra bytes")
	}
	return nil
}

func isUniversal(value asn1.RawValue, tag int, isCompound bool) bool {
	return value.Class == asn1.ClassUniversal && value.Tag == tag && value.IsCompound == isCompound
}

func childrenOf(value asn1.RawValue, tag int) ([]asn1.RawValue, error) {
	if !isUniversal(value, tag, true) {
		return nil, errors.New("ASN.1 value is not the expected sequence or set")
	}
	var children []asn1.RawValue
	for rest := value.Bytes; len(rest) > 0; {
		var child asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &child); err != nil {
			return nil, err
		}
		children = append(children, child)
	}
	return children, nil
}

func octetsOf(value asn1.RawValue) ([]byte, error) {
	if !isUniversal(value, asn1.TagOctetString, false) {
		return nil, errors.New("ASN.1 value is not an octet string")
	}
	return value.Bytes, nil
}

func integerOf(value asn1.RawValue) (int, error) {
	if isUniversal(value, asn1.TagEnum, false) {
		var enumerated asn1.Enumerated
		err := unmarshalExactly(value.FullBytes, &enumerated)
		return int(enumerated), err
	}
	var integer int
	err := unmarshalExactly(value.FullBytes, &integer)
	return integer, err
}

// booleanOf takes any byte other than zero as true, unlike encoding/asn1:
// some devices may not write DER's 0xff.
func booleanOf(value asn1.RawValue) (bool, error) {
	if !isUniversal(value, asn1.TagBoolean, false) || len(value.Bytes) != 1 {
		return false, errors.New("ASN.1 value is not a boolean")
	}
	return value.Bytes[0] != 0, nil
}
