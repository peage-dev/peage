---
'@peage/react-native': patch
---

Phones whose clock is wrong can now send requests. A signature is only valid for 30 to 60 seconds, so a phone whose clock was further off had every request refused with `401 invalid_signature`, and so did a request that reached the server long after it was signed. The client now signs the request again with the server's time, read from the `Date` header of the refusal, and sends it a second time. Later requests from the same client use the server's time from the start. If the second signature is refused too, the app gets the `401` as before, and the client goes back to the phone's clock.
