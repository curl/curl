---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Title: CURLINFO_ACTIVATIONS
Section: 3
Source: libcurl
See-also:
  - curl_easy_getinfo (3)
Protocol:
  - All
Added-in: 8.25.0
---

# NAME

CURLINFO_ACTIVATIONS - number of times transfer was processed

# SYNOPSIS

~~~c
#include <curl/curl.h>

CURLcode curl_easy_getinfo(CURL *handle, CURLINFO_ACTIVATIONS,
                           curl_off_t *count);
~~~

# DESCRIPTION

Pass a pointer to a curl_off_t to receive the total number of times a
transfer entered processing. This varies with timings, parallelism,
network events and application processing.

The high/low count is not a strong indicator for bad/good performance.
Often it is dominated by timings and amount of network data received
from the server.

When a redirect is followed, those activations are added as well.

# %PROTOCOLS%

# EXAMPLE

~~~c
int main(void)
{
  CURL *curl = curl_easy_init();
  if(curl) {
    CURLcode result;
    curl_off_t n;
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com");
    result = curl_easy_perform(curl);
    if(result == CURLE_OK) {
      result = curl_easy_getinfo(curl, CURLINFO_ACTIVATIONS, &n);
      if(result == CURLE_OK) {
        printf("Activations: %" CURL_FORMAT_CURL_OFF_T, n);
      }
    }
    /* always cleanup */
    curl_easy_cleanup(curl);
  }
}
~~~

# %AVAILABILITY%

# RETURN VALUE

curl_easy_getinfo(3) returns a CURLcode indicating success or error.

CURLE_OK (0) means everything was OK, non-zero means an error occurred, see
libcurl-errors(3).
