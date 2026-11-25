---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: happy-eyeballs-res-delay-ms
Arg: <ms>
Help: Wait for preferred DNS results
Added: 8.24.0
Category: connection timeout dns
Multi: single
See-also:
  - happy-eyeballs-timeout-ms
  - connect-timeout
  - ipv4
  - ipv6
Example:
  - --happy-eyeballs-res-delay-ms 100 $URL
---

# `--happy-eyeballs-res-delay-ms`

Set the Happy Eyeballs Resolution Delay in milliseconds. The default is 25 ms.

Happy Eyeballs is an algorithm that attempts to connect to both IPv4 and IPv6
addresses for dual-stack hosts, preferring IPv6. curl looks up the addresses
first and may get the IPv4 answer before the IPv6 one. Instead of connecting
right away, curl waits up to this many milliseconds for the IPv6 answer and
for any requested HTTPS service information. The wait ends early when those
answers are in. It is measured from the first usable address and later answers
do not restart it.

The Happy Eyeballs v3 draft recommends 25 ms for this delay in section 4.2.

Set this to 0 to start connecting as soon as a usable address is available.
Negative values are rejected.

Use --happy-eyeballs-timeout-ms to set the separate delay between connection
attempts.
