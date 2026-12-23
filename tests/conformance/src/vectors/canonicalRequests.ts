import { clientDataHashOf, sha256 } from '@peage/tests'

import type { CanonicalRequestVector } from './types.ts'

type RequestToDescribe = {
  description: string
  unixSeconds: number
  bucket: number
  method: string
  path: string
  body?: string | Uint8Array
}

function vectorOf({ body = '', ...request }: RequestToDescribe): CanonicalRequestVector {
  const bodyBytes = Buffer.from(body)
  const { bucket, method, path } = request
  const canonicalBytes = Buffer.concat([
    Buffer.from(`peage-request-v1\n${bucket}\n${method}\n${path}\n`),
    sha256(bodyBytes),
  ])
  const clientDataHash = clientDataHashOf({ bucket, method, path, body: bodyBytes })
  return {
    ...request,
    body: bodyBytes.toString('hex'),
    canonicalBytes: canonicalBytes.toString('hex'),
    clientDataHash: Buffer.from(clientDataHash).toString('hex'),
  }
}

export function canonicalRequestVectors(): CanonicalRequestVector[] {
  const atBucketStart = { unixSeconds: 1_779_742_950, bucket: 1_779_742_950 }
  return [
    {
      description: 'the example in wire-format.md',
      ...atBucketStart,
      method: 'GET',
      path: '/api/hello',
    },
    {
      description: 'the last second of a bucket',
      unixSeconds: 1_779_742_979,
      bucket: 1_779_742_950,
      method: 'GET',
      path: '/api/hello',
    },
    {
      description: 'the first second of the next bucket',
      unixSeconds: 1_779_742_980,
      bucket: 1_779_742_980,
      method: 'GET',
      path: '/api/hello',
    },
    {
      description: 'a JSON body',
      ...atBucketStart,
      method: 'POST',
      path: '/api/echo',
      body: '{"hello":"world"}',
    },
    {
      description: 'a body that is not UTF-8',
      ...atBucketStart,
      method: 'PUT',
      path: '/api/upload',
      body: Uint8Array.of(0x00, 0xff, 0x0a, 0x0d, 0x80),
    },
    {
      description: 'a path that must not be decoded, resolved or cleaned',
      ...atBucketStart,
      method: 'GET',
      path: '/a//b/../%2e%2E/c%2Fd?q=a+b&q=%20&empty=',
    },
  ].map(vectorOf)
}
