---
'@peage/react-native': patch
---

An iPad app running on a Mac no longer gets stuck when it is reinstalled or replaced by a build from another source, such as the App Store build replacing a TestFlight one. macOS keeps the app's data, and with it the keyId, but the Secure Enclave can no longer sign with its App Attest key, so every request failed with `NATIVE` before reaching the server. App Attest reports this as `DCError.unknownSystemFailure`, which now rejects with its own `E_UNKNOWN_SYSTEM_FAILURE` instead of `E_GENERATE_KEY`, `E_ATTEST` or `E_ASSERT`. Like `E_INVALID_INPUT`, it registers a new key once when signing with a keyId not registered since launch.
