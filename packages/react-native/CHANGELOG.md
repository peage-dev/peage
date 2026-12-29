# @peage/react-native

## 0.4.5

### Patch Changes

- ffa440c: Phones whose clock is wrong can now send requests. A signature is only valid for 30 to 60 seconds, so a phone whose clock was further off had every request refused with `401 invalid_signature`, and so did a request that reached the server long after it was signed. The client now signs the request again with the server's time, read from the `Date` header of the refusal, and sends it a second time. Later requests from the same client use the server's time from the start. If the second signature is refused too, the app gets the `401` as before, and the client goes back to the phone's clock.
- Updated dependencies
  - @peage/protocol@0.4.5

## 0.4.4

### Patch Changes

- Updated dependencies
  - @peage/protocol@0.4.4

## 0.4.3

### Patch Changes

- e326754: An iPad app running on a Mac no longer gets stuck when it is reinstalled or replaced by a build from another source, such as the App Store build replacing a TestFlight one. macOS keeps the app's data, and with it the keyId, but the Secure Enclave can no longer sign with its App Attest key, so every request failed with `NATIVE` before reaching the server. App Attest reports this as `DCError.unknownSystemFailure`, which now rejects with its own `E_UNKNOWN_SYSTEM_FAILURE` instead of `E_GENERATE_KEY`, `E_ATTEST` or `E_ASSERT`. Like `E_INVALID_INPUT`, it registers a new key once when signing with a keyId not registered since launch.
- Updated dependencies
  - @peage/protocol@0.4.3

## 0.4.2

### Patch Changes

- 98a06b6: On iOS, the client no longer gets stuck after the app is deleted and reinstalled. The keyId was kept in the Keychain, which outlives the app, while its App Attest key doesn't, so every request failed with `NATIVE` (`cause.code` `E_INVALID_INPUT`) before reaching the server. The keyId now lives in UserDefaults, which is deleted with the app; one stored by an earlier version moves there on first use, so updating keeps the registered key. A stored keyId that iOS still rejects this way is replaced by registering once. Apps that catch `E_INVALID_INPUT`, call `clearKey()` and retry can drop that workaround on this version; it still works, but is no longer needed. The pod now ships a privacy manifest for its UserDefaults use (reason `CA92.1`).
- Updated dependencies
  - @peage/protocol@0.4.2

## 0.4.1

### Patch Changes

- Updated dependencies
  - @peage/protocol@0.4.1

## 0.4.0

### Patch Changes

- Updated dependencies
  - @peage/protocol@0.4.0

## 0.3.1

### Patch Changes

- 0122df8: With `debugToken` set, `fetch` now always sends it instead of registering and signing, including on devices that can attest.
- Updated dependencies
  - @peage/protocol@0.3.1

## 0.3.0

### Minor Changes

- b7d6256: Add a `debugToken` option for development: on a device that can't attest, e.g. a simulator or Expo Go, `fetch` sends it in `X-Peage-Debug-Token` instead of registering and signing. The server must be configured with the same token. Android emulators with the Play Store count as able to attest.
- d1fdb83: Supports React Native 0.76 and later; it required 0.88 before.
- b7d6256: Generate one native assertion at a time per native module, so concurrent `fetch` calls no longer fail with App Attest's `DCError` 0; requests are still sent in parallel.
- b7d6256: `createPeageClient` no longer throws when the native module isn't linked, e.g. in Expo Go: `isSupported()` resolves false, and `register()` and `fetch()` reject with `UNSUPPORTED`, saying the native module isn't linked.

### Patch Changes

- Updated dependencies [b7d6256]
  - @peage/protocol@0.3.0

## 0.2.0

### Minor Changes

- ab507bb: Add `challengePath` and `solvePath` options to `createPeageClient`, resolved like `fetch`'s input: a path appended to `baseUrl`'s path, or a URL on `baseUrl`'s origin.

### Patch Changes

- Updated dependencies
  - @peage/protocol@0.2.0

## 0.1.0

### Minor Changes

- Initial release.

### Patch Changes

- Updated dependencies
  - @peage/protocol@0.1.0
