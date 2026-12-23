---
'@peage/core': patch
'@peage/store-redis': patch
---

An Android registration whose certificate chain has a negative serial number is now refused with `ATTESTATION_INVALID`. Google's revocation list has no way to name such a certificate, and no known device sends one. A revocation list with a negative serial number is now malformed, and the Redis key record format no longer has a sign.
