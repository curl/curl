---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: time-cond
Short: z
Arg: <time>
Help: Transfer based on a time condition
Protocols: HTTP FTP FILE
Category: http ftp file
Added: 5.8
Multi: single
See-also:
  - etag-compare
  - remote-time
Example:
  - -z "Wed 01 Sep 2021 12:18:00" $URL
  - -z "-Wed 01 Sep 2021 12:18:00" $URL
  - -z file $URL
---

# `--time-cond`

Request a file based on its last modification time. If curl cannot parse the
date expression as a date, it treats it as a filename and tries to use that
file's modification time (mtime). See the *curl_getdate(3)* man page for date
expression details.

By default, curl requests a document modified after the specified time.
Start the date expression with a dash (-) to request a document last modified
at or before that time.

If provided a non-existing file, curl outputs a warning about that fact and
proceeds to do the transfer without a time condition.
