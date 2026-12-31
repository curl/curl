---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: libcurl
Arg: <file>
Help: Generate libcurl code for this command line
Added: 7.16.1
Category: curl global
Multi: single
Scope: global
See-also:
  - verbose
Example:
  - --libcurl client.c $URL
---

# `--libcurl`

Append this option to any ordinary curl command line, and you get
libcurl-using C source code written to the file that does the equivalent of
what your command-line operation does.

When combined with --parallel, the generated code performs transfers
sequentially.

The source code output should be considered example code and is not production
ready. You must double-check that the code actually does what you want it do.

To keep the generated example readable, curl abbreviates POST bodies longer
than 2000 bytes. The generated `CURLOPT_POSTFIELDSIZE_LARGE` setting can still
contain the original body size. Before running the example, supply the intended
POST body and set its size to match.
