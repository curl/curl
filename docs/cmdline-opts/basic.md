---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: basic
Help: HTTP Basic Authentication
Protocols: HTTP
Category: auth http
Added: 7.10.6
Multi: boolean
See-also:
  - proxy-basic
Example:
  - -u name:password --basic $URL
---

# `--basic`

Use HTTP Basic authentication with the remote host. This method is the default
and this option is usually pointless. It does not disable other previously
enabled authentication methods.

Used together with --user.
