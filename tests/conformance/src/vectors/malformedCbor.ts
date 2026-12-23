import {
  encodeCborMapOfEncodedEntries,
  encodeIndefiniteByteString,
  encodeLongFormTextString,
} from '@peage/tests'
import { encode, Tag } from 'cbor2'

type MalformedCbor = { flaw: string; referenceError: string; bytes: Uint8Array }

function encodeEntry([key, value]: [string, unknown]): [Uint8Array, Uint8Array] {
  return [encode(key), encode(value)]
}

/**
 * A map a server accepts, re-encoded in ways it must refuse although a lenient
 * decoder would read the same values. The last field must be a byte string.
 */
export function malformedEncodingsOf(
  subject: string,
  fields: Record<string, unknown>,
  lastField: { name: string; bytes: Uint8Array },
): MalformedCbor[] {
  const complete = { ...fields, [lastField.name]: lastField.bytes }
  const firstEntries = Object.entries(fields).map(encodeEntry)
  const lastValue = encode(lastField.bytes)
  const entries = [...firstEntries, encodeEntry([lastField.name, lastField.bytes])]
  const notTextKeyed = `App Attest ${subject} is not a CBOR map with text keys`
  return [
    {
      flaw: 'a repeated key',
      referenceError: 'Duplicate key',
      bytes: encodeCborMapOfEncodedEntries([...entries, ...entries.slice(-1)]),
    },
    {
      flaw: 'the length of a key not in its shortest form',
      referenceError: 'Unexpectedly long integer encoding',
      bytes: encodeCborMapOfEncodedEntries([
        ...firstEntries,
        [encodeLongFormTextString(lastField.name), lastValue],
      ]),
    },
    {
      flaw: `${lastField.name} as an indefinite-length byte string`,
      referenceError: 'Streaming not supported',
      bytes: encodeCborMapOfEncodedEntries([
        ...firstEntries,
        [encode(lastField.name), encodeIndefiniteByteString(lastField.bytes)],
      ]),
    },
    {
      flaw: `${lastField.name} in a CBOR tag`,
      referenceError: `App Attest ${subject} ${lastField.name} is`,
      bytes: encodeCborMapOfEncodedEntries([
        ...firstEntries,
        [encode(lastField.name), encode(new Tag(64, lastField.bytes))],
      ]),
    },
    {
      flaw: 'an integer key',
      referenceError: notTextKeyed,
      bytes: encodeCborMapOfEncodedEntries([...entries, [encode(1), encode(0)]]),
    },
    {
      flaw: 'the self-described CBOR tag around it',
      referenceError: notTextKeyed,
      bytes: encode(new Tag(55799, complete)),
    },
    {
      flaw: 'another CBOR item after it',
      referenceError: 'Extra data in input',
      bytes: Buffer.concat([encode(complete), encode(0)]),
    },
  ]
}
