---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: proxy-curves
Arg: <list>
Help: (EC) TLS key exchange algorithms for proxy
Protocols: TLS
Added: 8.25.0
Category: proxy tls
Multi: single
See-also:
  - curves
  - proxy-ciphers
  - proxy
Example:
  - --proxy-curves X25519 -x https://proxy.example $URL
---

# `--proxy-curves`

Same as --curves but used in HTTPS proxy context.

Set specific curves to use during SSL session establishment with your HTTPS
proxy. Multiple algorithms can be provided by separating them with `:` (e.g.
`X25519:P-521`).

This option only applies to the connection to the HTTPS proxy itself, and
--curves has no effect on that connection.

This option is used when curl is built to use OpenSSL or wolfSSL.
