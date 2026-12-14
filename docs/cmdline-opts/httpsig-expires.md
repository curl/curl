---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: httpsig-expires
Protocols: HTTP
Arg: <seconds>
Help: Lifetime of HTTP Message Signatures
Category: auth http
Added: 8.25.0
Multi: single
Experimental: yes
See-also:
  - httpsig-key
  - httpsig-nonce
  - httpsig-tag
Example:
  - --httpsig-key @key.hex --httpsig-keyid "my-key" --httpsig-expires 300 $URL
---

# `--httpsig-expires`

Make HTTP Message Signatures expire this many seconds after they are created.
curl adds an `expires` parameter to the `Signature-Input` header, set to the
creation time plus the given number of seconds. A server is expected to reject
the signature after that time.

Zero means no `expires` parameter, which is the default. The valid range for
\<seconds\> is 0 to 86400 (one day).
