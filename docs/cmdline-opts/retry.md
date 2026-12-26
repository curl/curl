---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: retry
Arg: <num>
Added: 7.12.3
Help: Retry request if transient problems occur
Category: curl
Multi: single
See-also:
  - retry-max-time
  - retry-connrefused
  - retry-delay
Example:
  - --retry 7 $URL
---

# `--retry`

If a transient error is returned when curl tries to perform a transfer, it
retries this number of times before giving up. Setting the number to 0 makes
curl do no retries (which is the default). Transient error means either: a
timeout, an FTP 4xx response code or an HTTP 408, 429, 500, 502, 503, 504, 522
or 524 response code.

When curl is about to retry a transfer, it first waits one second and then for
all forthcoming retries it doubles the waiting time until it reaches 10
minutes, which then remains the set fixed delay time between the rest of the
retries. By using --retry-delay you disable this exponential backoff
algorithm. See also --retry-max-time to limit the total time allowed for
retries.

curl complies with the Retry-After: response header if one was present to know
when to issue the next retry (added in 7.66.0). That means the server can
override the retry delay. To handle server retry delays that may be longer
than expected, you can use --retry-max-time to limit the total retry time.

Before retrying, curl removes data that the failed attempt wrote to an output
file set with --output or --remote-name. It cannot do that for data written to
stdout, a pipe or a shell redirect, so a retry after a partially received
transfer, such as a timeout in the middle of the body, may produce duplicate
data there. Write to an output file instead, or avoid --retry when the output
is redirected.

With "--continue-at -", a retry of a failed HTTP download keeps that data and
gets the rest of the file (added in 8.17.0). If the `ETag:` or `Last-Modified:`
header shows that the remote file has changed in the meantime, the next retry
starts over (added in 8.25.0).
