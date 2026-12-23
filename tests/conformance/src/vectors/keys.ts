import type { KeyObject } from 'node:crypto'

/** The base64 SPKI DER a key record holds. */
export function spkiOf(publicKey: KeyObject): string {
  return publicKey.export({ format: 'der', type: 'spki' }).toString('base64')
}
