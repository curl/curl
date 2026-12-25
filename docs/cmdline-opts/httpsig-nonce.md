---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: httpsig-nonce
Protocols: HTTP
Help: Add a nonce to HTTP Message Signatures
Category: auth http
Added: 8.25.0
Multi: boolean
Experimental: yes
See-also:
  - httpsig-key
  - httpsig-expires
  - httpsig-tag
Example:
  - --httpsig-key @key.hex --httpsig-keyid "my-key" --httpsig-nonce $URL
---

# `--httpsig-nonce`

Add a `nonce` parameter with a new random value to each HTTP Message Signature
curl creates. A server can remember the values it has seen and reject a signed
request that is sent a second time.
