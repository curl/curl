---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: dump-args
Help: Dump command line arguments and exit
Added: 8.25.0
Category: global
Multi: single
Scope: global
See-also:
  - help
Example:
  - --dump-args
---

# `--dump-args`

This is a diagnostic option that dumps command line arguments to stdout in text
and hexadecimal format and then exits. It must be the first option provided. No
transfer takes place.

This option is useful to see if curl is receiving properly escaped data. You
would add `--dump-args` as the first option to the command line you want to
investigate.
