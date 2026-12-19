---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Title: curl_easy_header_origin
Section: 3
Source: libcurl
See-also:
  - curl_easy_getinfo (3)
  - curl_easy_setopt (3)
  - CURLOPT_HEADERFUNCTION (3)
  - CURLOPT_HEADERDATA (3)
Protocol:
  - HTTP
Added-in: 8.25.0
---

# NAME

curl_easy_header_origin - header data origin

# SYNOPSIS

~~~c
#include <curl/curl.h>

unsigned int curl_easy_header_origin(CURL *curl);
~~~

# DESCRIPTION

When the header callback (CURLOPT_HEADERFUNCTION(3)) is invoked to deliver
received headers to the application, this function allows the application to
figure out the *origin* of the specific header.

The callback may get headers from a CONNECT response (CURLH_CONNECT),
intermediate 1xx headers (CURLH_1XX), headers of the final response
(CURLH_HEADER), and trailers of the final response (CURLH_TRAILER).

See curl_easy_header(3) for more origin documentation.

This function only works when called within a header callback.

# %PROTOCOLS%

# EXAMPLE

~~~c

/* we pass a pointer to this struct to the callback */
struct customdata {
  CURL *easy;
  void *ptr;
};

static size_t headercb(char *buffer, size_t size, size_t nitems, void *p)
{
  struct customdata *c = (struct customdata *)p;
  unsigned int origin = curl_easy_header_origin(c->easy);
  printf("origin: %u\n", origin);
  return 0;
}

int main(void)
{
  CURL *curl = curl_easy_init();
  if(curl) {
    struct customdata custom;
    custom.easy = curl;
    custom.ptr = NULL;
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/");
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, headercb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &custom);

    curl_easy_perform(curl);
  }
  return 0;
}
~~~

# %AVAILABILITY%

# RETURN VALUE

This function returns the origin. If it cannot return this information, or if
the function is called in the wrong context, it returns zero (0).
