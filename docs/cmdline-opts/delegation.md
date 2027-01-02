---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: delegation
Arg: <LEVEL>
Help: GSS-API delegation permission
Protocols: GSS/kerberos
Category: auth
Added: 7.22.0
Multi: single
See-also:
  - insecure
  - ssl
Example:
  - --delegation "none" $URL
---

# `--delegation`

Set LEVEL to control GSS-API credential delegation. Delegation also applies
to HTTP proxies using Negotiate and, in GSS-API builds, to SOCKS5 proxies
using GSS-API. A proxy can use delegated credentials to authenticate to
other services on your behalf.

## none
Do not allow any delegation. This is the default.

## policy
Delegates if and only if the OK-AS-DELEGATE flag is set in the Kerberos
service ticket, which is a matter of realm policy.

## always
Allow unconditional credential delegation to the authenticated peer.
