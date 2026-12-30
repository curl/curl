---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: url-query
Arg: <data>
Help: Add a URL query part
Added: 7.87.0
Category: http post upload
Multi: append
See-also:
  - data-urlencode
  - get
Example:
  - --url-query name=val $URL
  - --url-query =encodethis http://example.net/foo
  - --url-query name@file $URL
  - --url-query @fileonly $URL
  - --url-query "+name=%20foo" $URL
---

# `--url-query`

Add a piece of data, usually a name + value pair, to the end of the URL query
part. The syntax is identical to that used for --data-urlencode with one
extension:

If the argument starts with a '+' (plus), the rest of the string is provided
as-is unencoded.

When used with --get, curl appends the --url-query parts after any data that
--get adds to the query.

The query part of a URL is the one following the question mark on the right
end.
