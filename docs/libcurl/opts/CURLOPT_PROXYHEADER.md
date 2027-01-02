---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Title: CURLOPT_PROXYHEADER
Section: 3
Source: libcurl
See-also:
  - CURLOPT_HEADEROPT (3)
  - CURLOPT_HTTPHEADER (3)
  - CURLOPT_PROXYUSERPWD (3)
Protocol:
  - All
Added-in: 7.37.0
Example:
  - proxy-tunnel.c
---

# NAME

CURLOPT_PROXYHEADER - set of HTTP headers to pass to proxy

# SYNOPSIS

~~~c
#include <curl/curl.h>

CURLcode curl_easy_setopt(CURL *handle, CURLOPT_PROXYHEADER,
                          struct curl_slist *headers);
~~~

# DESCRIPTION

Pass a pointer to a linked list of HTTP headers to pass in your HTTP request
sent to a proxy. The rules for this list is identical to the
CURLOPT_HTTPHEADER(3) option's.

The headers set with this option is only ever used in requests sent to a proxy
- when there is also a request sent to a host.

The first line in a request (containing the method, usually a GET or POST) is
NOT a header and cannot be replaced using this option. Only the lines
following the request-line are headers. Adding this method line in this list
of headers causes your request to send an invalid header.

Using this option multiple times makes the last set list override the previous
ones. Set it to NULL to disable its use again.

Before libcurl 8.24.0, the list was not copied and needed to be kept around
until after the transfer has completed. From libcurl 8.24.0 on, the passed
list *is* copied and the application can discard it immediately.
As a consequence the call fails when running out of memory and modifications
to the slist after the call no longer have any effect.

These headers are not part of the proxy tunnel reuse matching. A transfer can
reuse a proxy tunnel that an earlier transfer set up with a different
`Proxy-Authorization:` header, and the header set here is then not sent to the
proxy. Credentials set with CURLOPT_PROXYUSERPWD(3), CURLOPT_PROXYUSERNAME(3)
or CURLOPT_PROXYPASSWORD(3), or given in the proxy URL, are compared before a
tunnel is reused.

# DEFAULT

NULL

# SECURITY CONCERNS

libcurl does not consider custom proxy headers when looking for an existing
alive proxy connection for reuse. The application using libcurl needs to be
aware and if this is an issue, take precautions to not reuse undesired
connections.

See also the security concerns mentioned for CURLOPT_HTTPHEADER(3).

# %PROTOCOLS%

# EXAMPLE

~~~c
int main(void)
{
  CURL *curl = curl_easy_init();

  struct curl_slist *list;

  if(curl) {
    CURLcode result;
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com");
    curl_easy_setopt(curl, CURLOPT_PROXY, "http://proxy.example.com:80");

    list = curl_slist_append(NULL, "Shoesize: 10");
    list = curl_slist_append(list, "Accept:");

    result = curl_easy_setopt(curl, CURLOPT_PROXYHEADER, list);
    curl_slist_free_all(list); /* free the list again */

    if(!result)
      result = curl_easy_perform(curl);

    curl_easy_cleanup(curl);
  }
}
~~~

# %AVAILABILITY%

# RETURN VALUE

curl_easy_setopt(3) returns a CURLcode indicating success or error.

CURLE_OK (0) means everything was OK, non-zero means an error occurred, see
libcurl-errors(3).
