---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Title: curl_mime_init
Section: 3
Source: libcurl
See-also:
  - CURLOPT_MIMEPOST (3)
  - curl_mime_addpart (3)
  - curl_mime_free (3)
  - curl_mime_subparts (3)
Protocol:
  - HTTP
  - IMAP
  - SMTP
Added-in: 7.56.0
Example:
  - mime-cb.c
  - mime-options.c
  - multi-post.c
  - postit2.c
  - smtp-mime.c
---

# NAME

curl_mime_init - create a mime handle

# SYNOPSIS

~~~c
#include <curl/curl.h>

curl_mime *curl_mime_init(CURL *easy_handle);
~~~

# DESCRIPTION

curl_mime_init(3) creates a handle to a new empty mime structure.
This mime structure can be subsequently filled using the mime API, then
attached to some easy handle using option CURLOPT_MIMEPOST(3) within
a curl_easy_setopt(3) call or added as a multipart in another mime
handle's part using curl_mime_subparts(3).

*easy_handle* is used for part separator randomization and error
reporting. Since 7.87.0, it is only used during this call and does not need to
be the final target handle. Before 7.87.0, it must remain valid for as long as
the mime structure is used, except by curl_mime_free(3).

Since 7.87.0, *easy_handle* can be NULL, in which case the part separator is
still random but no error details are reported if generating it fails.

Using a mime handle is the recommended way to post an HTTP form, format and
send a multi-part email with SMTP or upload such an email to an IMAP server.

# %PROTOCOLS%

# EXAMPLE

~~~c
int main(void)
{
  CURL *easy = curl_easy_init();
  curl_mime *mime;
  curl_mimepart *part;

  /* Build an HTTP form with a single field named "data", */
  mime = curl_mime_init(easy);
  part = curl_mime_addpart(mime);
  curl_mime_data(part, "This is the field data", CURL_ZERO_TERMINATED);
  curl_mime_name(part, "data");

  /* Post and send it. */
  curl_easy_setopt(easy, CURLOPT_MIMEPOST, mime);
  curl_easy_setopt(easy, CURLOPT_URL, "https://example.com");
  curl_easy_perform(easy);

  /* Clean-up. */
  curl_easy_cleanup(easy);
  curl_mime_free(mime);
}
~~~

# %AVAILABILITY%

# RETURN VALUE

A mime struct handle, or NULL upon failure.
