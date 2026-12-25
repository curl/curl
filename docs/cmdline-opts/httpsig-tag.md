---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: httpsig-tag
Protocols: HTTP
Arg: <tag>
Help: Tag for HTTP Message Signatures
Category: auth http
Added: 8.25.0
Multi: single
Experimental: yes
See-also:
  - httpsig-key
  - httpsig-expires
  - httpsig-nonce
Example:
  - --httpsig-key @key.hex --httpsig-keyid "my-key" --httpsig-tag "my-app" $URL
---

# `--httpsig-tag`

Add a `tag` parameter with this value to the `Signature-Input` header. The tag
names the application or protocol the signature is made for, so that a server
can tell signatures made for different purposes apart. The tag may only contain
printable ASCII characters.
