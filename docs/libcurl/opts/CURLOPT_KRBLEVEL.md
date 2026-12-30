---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Title: CURLOPT_KRBLEVEL
Section: 3
Source: libcurl
See-also:
  - CURLOPT_USE_SSL (3)
Protocol:
  - FTP
Added-in: 7.16.4
Deprecated-in: 8.17.0
---

# NAME

CURLOPT_KRBLEVEL - obsolete Kerberos security level

# SYNOPSIS

~~~c
#include <curl/curl.h>

CURLcode curl_easy_setopt(CURL *handle, CURLOPT_KRBLEVEL, char *level);
~~~

# DESCRIPTION

Deprecated. It serves no purpose anymore.

# DEFAULT

NULL

# %PROTOCOLS%

# HISTORY

Functionality removed in 8.17.0

This option was known as CURLOPT_KRB4LEVEL up to 7.16.3

# DEPRECATED

Deprecated since 8.17.0

# %AVAILABILITY%

# RETURN VALUE

curl_easy_setopt(3) returns a CURLcode indicating success or error.

CURLE_OK (0) means everything was OK, non-zero means an error occurred, see
libcurl-errors(3).
