---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Title: CURLOPT_HTTPSIG_EXPIRES
Section: 3
Source: libcurl
See-also:
  - CURLOPT_HTTPSIG_ALGORITHM (3)
  - CURLOPT_HTTPSIG_NONCE (3)
  - CURLOPT_HTTPSIG_TAG (3)
Protocol:
  - HTTP
Added-in: 8.25.0
Example:
  - httpsig.c
---

# NAME

CURLOPT_HTTPSIG_EXPIRES - lifetime of HTTP Message Signatures

# SYNOPSIS

~~~c
#include <curl/curl.h>

CURLcode curl_easy_setopt(CURL *handle, CURLOPT_HTTPSIG_EXPIRES, long seconds);
~~~

# DESCRIPTION

This feature is **experimental** and may change before it is considered
stable. We advise against using it in production.

Pass a long with the number of seconds an RFC 9421 HTTP Message Signature
stays valid after it is created. libcurl adds an `expires` parameter to the
`Signature-Input` header, set to the creation time plus this many seconds. A
server is expected to reject the signature after that time.

Set it to zero to not add the `expires` parameter. A negative value returns
CURLE_BAD_FUNCTION_ARGUMENT. The maximum is 86400 seconds (one day). Larger
values are treated as 86400.

# DEFAULT

0

# %PROTOCOLS%

# EXAMPLE

~~~c
int main(void)
{
  CURL *curl = curl_easy_init();

  if(curl) {
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/api");
    curl_easy_setopt(curl, CURLOPT_HTTPSIG_ALGORITHM, CURLHTTPSIG_ED25519);
    curl_easy_setopt(curl, CURLOPT_HTTPSIG_KEY,
                     "9f8362f87a484a954e6e740c5b4c0e84"
                     "229139a20aa8ab56ff66586f6a7d29c5");
    curl_easy_setopt(curl, CURLOPT_HTTPSIG_KEYID, "my-key-id");
    curl_easy_setopt(curl, CURLOPT_HTTPSIG_EXPIRES, 300L);
    curl_easy_perform(curl);
  }
}
~~~

# %AVAILABILITY%

# RETURN VALUE

curl_easy_setopt(3) returns a CURLcode indicating success or error.

CURLE_OK (0) means everything was OK, non-zero means an error occurred, see
libcurl-errors(3).
