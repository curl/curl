---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: cert-type
Protocols: TLS
Arg: <type>
Help: Certificate type (DER/PEM/ENG/PROV/P12)
Category: tls
Added: 7.9.3
Multi: single
See-also:
  - cert
  - key
  - key-type
Example:
  - --cert-type PEM --cert file $URL
---

# `--cert-type`

Set type of the provided client certificate. PEM, DER, ENG, PROV and P12 are
recognized types.

The default type depends on the TLS backend and is usually PEM. For Schannel
it is P12. If --cert is a pkcs11: URI then ENG or PROV is the default type
(depending on OpenSSL version).

Schannel on Windows desktop also accepts "P12-PERSIST". This explicitly
allows curl to place the client private key in a temporary Windows user key
container so that Schannel can open it during the handshake. curl attempts to
remove the key when it releases the associated credentials. The key can
remain on disk if removal fails or the process terminates abruptly. Use
this type only when temporary private-key storage is acceptable.
