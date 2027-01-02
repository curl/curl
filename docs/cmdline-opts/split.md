---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: split
Help: Use multiple connections for one download
Protocols: HTTP
Category: connection http curl
Added: 8.25.0
Multi: boolean
See-also:
  - parallel-max-host
  - continue-at
  - retry
Example:
  - --split -O $URL
---

# `--split`

Allow curl to download one file over more than one connection at a time,
when that makes the download faster. This can help when a single connection
cannot use all of the available bandwidth, for example over long distances
or when the server limits the speed of each connection.

curl starts the download as usual. When it has run for a while and has a
good while left, curl asks for the later part of the remaining data with a
separate range request and stops the first transfer where that part begins.
curl keeps adding connections, up to four, while each one makes the download
clearly faster or while the download runs much slower than it already did,
and replaces a connection that is done while others still have a long way to
go. It adds none while saving the data is slower than the network.
--parallel-max-host lowers the limit. With --parallel, the extra transfers
count toward --parallel-max.

The extra requests use HTTP/1.1, each over a connection of its own, and go
to the URL the first transfer ended up at after any redirects. curl does not
split a redirected download, also when it stays on the same host, if the
request has credentials, a client certificate, a cookie set with --cookie, an
automatic Referer: or any --header. It drops an extra request that would not
use the same protocol as the first transfer, HTTP or HTTPS, because what curl
knows about HSTS has changed.

curl splits a download only when it is safe: the transfer is an HTTP GET
that saves to a regular local file (or uses --out-null), the size is known, the
content is not compressed and the server identifies the content with a strong
ETag, or with a Last-Modified time if there is no ETag. Every extra response
must have the same ETag or Last-Modified time, the same total size and
exactly the asked range, otherwise curl drops it and continues with the
transfers it already has. If the server does not support ranges, the
download continues as a normal single transfer.

The output file always holds the beginning of the data without gaps. Data for
later parts is kept in temporary files next to it, which are removed
automatically, and is added to the output file when everything before it has
arrived. While the download runs, these files can take up as much disk space
again as the file itself. If a transfer fails, the transfer before it takes
over its data when it can. Otherwise the download fails, the file is left with
the data received in order, like for a download that is not split, and --retry
retries the download as a whole.

With --split, curl shows the progress meter of --parallel, with the number of
transfers in use, also when the download is not split; --progress-bar has no
effect. The --write-out variables `size_download`, `speed_download`,
`time_total` and `num_connects` describe the whole download.

This option has no effect together with --range, --compressed,
--tr-encoding, --raw, --limit-rate, --speed-limit, --ignore-content-length,
--include, --head, --request, --libcurl, --http2-prior-knowledge or
--http3-only, when saving to stdout, or for uploads.
