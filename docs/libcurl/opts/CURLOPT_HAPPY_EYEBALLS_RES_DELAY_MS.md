---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Title: CURLOPT_HAPPY_EYEBALLS_RES_DELAY_MS
Section: 3
Source: libcurl
Protocol:
  - All
See-also:
  - CURLOPT_CONNECTTIMEOUT_MS (3)
  - CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS (3)
  - CURLOPT_IPRESOLVE (3)
Added-in: 8.24.0
---

# NAME

CURLOPT_HAPPY_EYEBALLS_RES_DELAY_MS - wait for preferred DNS results

# SYNOPSIS

~~~c
#include <curl/curl.h>

CURLcode curl_easy_setopt(CURL *handle, CURLOPT_HAPPY_EYEBALLS_RES_DELAY_MS,
                          long delay);
~~~

# DESCRIPTION

Pass a long specifying the Happy Eyeballs Resolution Delay in milliseconds.

Happy Eyeballs is an algorithm that controls connecting to a host that
resolves to more than one IP address. A common setup is to expose an IPv4 and
IPv6 address (dual-stack), where IPv6 is preferred. libcurl looks up the
addresses first and may get the IPv4 answer before the IPv6 one. Instead of
connecting right away, it waits up to *delay* milliseconds for the IPv6
answer and for any requested HTTPS service information. The delay ends early
when those answers are in.

The delay is measured from the first usable address. Receiving another DNS
result does not restart it. Empty address answers and HTTPS records without
usable addresses do not start it.

As an example, for a host that resolves to 'a1_v4' and 'a2_v6', the IPv4
answer may arrive first. libcurl then waits up to 25ms in the default setting
for the IPv6 answer. When 'a2_v6' arrives within that time, libcurl connects
to it first. When the delay expires, libcurl starts connecting to 'a1_v4' and
keeps resolving.

The Happy Eyeballs v3 draft recommends 25 ms for this delay in section 4.2.

Set *delay* to 0 to proceed as soon as a usable address is available. Negative
values are rejected with CURLE_BAD_FUNCTION_ARGUMENT. When the delay expires,
connection attempts start while outstanding DNS queries continue. The
connection timeout set with CURLOPT_CONNECTTIMEOUT_MS(3) still applies.

With a synchronous resolver, libcurl cannot act on individual address results
while the blocking lookup is running.

Use CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS(3) to set the separate delay between
connection attempts.

# DEFAULT

CURL_HET_RES_DEFAULT (currently defined as 25L)

# %PROTOCOLS%

# EXAMPLE

~~~c
int main(void)
{
  CURL *curl = curl_easy_init();
  if(curl) {
    CURLcode result;
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com");

    /* Wait up to 100 milliseconds for preferred DNS results */
    curl_easy_setopt(curl, CURLOPT_HAPPY_EYEBALLS_RES_DELAY_MS, 100L);

    result = curl_easy_perform(curl);

    /* always cleanup */
    curl_easy_cleanup(curl);
  }
}
~~~

# %AVAILABILITY%

# RETURN VALUE

curl_easy_setopt(3) returns a CURLcode indicating success or error.

CURLE_OK (0) means everything was OK, non-zero means an error occurred, see
libcurl-errors(3).
