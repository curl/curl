---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: remote-header-name
Short: J
Protocols: HTTP
Help: Use the header-provided filename
Category: output http
Added: 7.20.0
Multi: boolean
See-also:
  - remote-name
Example:
  - -OJ https://example.com/file
---

# `--remote-header-name`

Tell the --remote-name option to use the server-specified Content-Disposition
filename instead of extracting a filename from the URL. If the server-provided
filename contains a path, that is stripped off before the filename is used.

The file is saved in the current directory, or in the directory specified with
--output-dir.

If the server specifies a filename and a file with that name already exists in
the destination directory, it is not overwritten and an error occurs - unless
you allow it by using the --clobber option. If the server does not specify a
filename then this option has no effect.

There is no attempt to decode %-sequences (yet) in a name from the `filename`
field, so this option may provide you with rather unexpected filenames.

If the header has a `filename*` field (a filename with an explicit character
set) that holds a UTF-8 name, curl decodes that name and picks it over the one
from the `filename` field (added in 8.25.0). A decoded name with other
characters than ASCII is only used where filenames are UTF-8: in a UTF-8
locale, or on Windows with a curl that has the Unicode feature or when the
active code page is UTF-8 (`CP_UTF8`). Otherwise curl uses the `filename`
field.

Starting in 8.19.0, when curl follows redirects, it falls back and uses the
filename extracted from the last redirect header if no `Content-Disposition:`
header provides a filename.

**WARNING**: Exercise judicious use of this option, especially on Windows. A
rogue server could send you the name of a DLL or other file that could be
loaded automatically by Windows or some third party software.
