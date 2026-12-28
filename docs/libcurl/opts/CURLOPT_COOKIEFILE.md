---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Title: CURLOPT_COOKIEFILE
Section: 3
Source: libcurl
See-also:
  - CURLOPT_COOKIE (3)
  - CURLOPT_COOKIEJAR (3)
  - CURLOPT_COOKIESESSION (3)
Protocol:
  - HTTP
Added-in: 7.1
Example:
  - cookie_interface.c
  - cookiejar.c
  - cookiesession.c
  - crawler.c
---

# NAME

CURLOPT_COOKIEFILE - filename to read cookies from

# SYNOPSIS

~~~c
#include <curl/curl.h>

CURLcode curl_easy_setopt(CURL *handle, CURLOPT_COOKIEFILE, char *filename);
~~~

# DESCRIPTION

Pass a pointer to a null-terminated string as parameter. It should point to
the filename of your file holding cookie data to read. The cookie data can be
in either the old Netscape / Mozilla cookie data format or regular HTTP
headers (Set-Cookie style) dumped to a file.

It also enables the cookie engine, making libcurl parse and send cookies on
subsequent requests with this handle.

By passing the empty string ("") to this option, you enable the cookie engine
without reading any initial cookies. If you tell libcurl the filename is "-"
(a single minus sign), libcurl instead reads from stdin.

This option only **reads** cookies. To make libcurl write cookies to file, see
CURLOPT_COOKIEJAR(3).

If you read cookies from a plain HTTP headers file, make sure each
`Set-Cookie` line specifies a `Domain` attribute. Without an explicit domain,
libcurl cannot reliably associate the cookie with a host and it may be applied
in unexpected ways. We suggest using the Netscape file format instead.

The application does not have to keep the string around after setting this
option.

If you use this option multiple times, you add more files to read cookies
from. Setting this option to NULL disables the cookie engine and clears the
list of files to read cookies from.

The cookies are loaded from the specified file(s) when the transfer starts,
not when this option is set.

libcurl ignores filenames which do not exist or point to a directory.

# SECURITY CONCERNS

Passing a nonexistent filename also enables the cookie engine, as this
document previously noted. We strongly advise against relying on this
behavior, because it is hard to ensure the file remains nonexistent over time:
if a file is later created at that path, libcurl reads cookies from it. Pass
an empty string ("") instead to enable the cookie engine without reading a
cookie file.

# DEFAULT

NULL

# %PROTOCOLS%

# EXAMPLE

~~~c
int main(void)
{
  CURL *curl = curl_easy_init();
  if(curl) {
    CURLcode result;
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/foo.bin");

    /* get cookies from an existing file */
    curl_easy_setopt(curl, CURLOPT_COOKIEFILE, "/tmp/cookies.txt");

    result = curl_easy_perform(curl);

    curl_easy_cleanup(curl);
  }
}
~~~

# Cookie file format

The cookie file format and general cookie concepts in curl are described
online here: https://curl.se/docs/http-cookies.html

# %AVAILABILITY%

# RETURN VALUE

curl_easy_setopt(3) returns a CURLcode indicating success or error.

CURLE_OK (0) means everything was OK, non-zero means an error occurred, see
libcurl-errors(3).
