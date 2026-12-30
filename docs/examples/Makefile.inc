#***************************************************************************
#                                  _   _ ____  _
#  Project                     ___| | | |  _ \| |
#                             / __| | | | |_) | |
#                            | (__| |_| |  _ <| |___
#                             \___|\___/|_| \_\_____|
#
# Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
#
# This software is licensed as described in the file COPYING, which
# you should have received as part of this distribution. The terms
# are also available at https://curl.se/docs/copyright.html.
#
# You may opt to use, copy, modify, merge, publish, distribute and/or sell
# copies of the Software, and permit persons to whom the Software is
# furnished to do so, under the terms of the COPYING file.
#
# This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF ANY
# KIND, either express or implied.
#
# SPDX-License-Identifier: curl
#
###########################################################################
# Shared between CMakeLists.txt and Makefile.am

# These are all libcurl example programs to be test compiled
check_PROGRAMS = \
  10-at-a-time \
  address-scope \
  altsvc \
  anyauthput \
  aws-sigv4 \
  block_ip \
  cainfo-blob \
  certinfo \
  chkspeed \
  clientcert-blob \
  conditional \
  conditional-large \
  conn-reuse \
  connect-to \
  cookie \
  cookiejar \
  cookie_interface \
  cookiesession \
  debug \
  default-scheme \
  disallow-username \
  dns-bind \
  dns-servers \
  doh \
  doh-ssl \
  easy-duphandle \
  easy-escape \
  easy-options \
  easy-pause \
  ech \
  externalsocket \
  fileupload \
  forbid-reuse \
  ftp-ascii \
  ftp-delete \
  ftp-fnmatch \
  ftp-listonly \
  ftp-mode \
  ftp-quote \
  ftp-ssl-auth \
  ftp-wildcard \
  ftpget \
  ftpgetinfo \
  ftpgetresp \
  ftpsget \
  ftpupload \
  ftpuploadfrommem \
  ftpuploadresume \
  getdate \
  getinfo \
  getinfo-auth \
  getinfo-conn \
  getinfo-ftp \
  getinfo-http \
  getinfo-proxy \
  getinfo-rtsp \
  getinfo-sizes \
  getinfo-timings \
  getinfo-timings-us \
  getinfo-tls \
  getinmemory \
  getredirect \
  getreferrer \
  global-init-mem \
  gssapi-delegation \
  happy-eyeballs \
  haproxy \
  haproxy-protocol \
  headerapi \
  hsts \
  hsts-preload \
  http-200aliases \
  http-decoding \
  http-get \
  http-keep-sending \
  http-options \
  http-post \
  http-prio \
  http-stream-weight \
  http-transfer-encoding \
  http2-download \
  http2-pushinmemory \
  http2-serverpush \
  http2-upload \
  http3 \
  http3-present \
  httpcustomheader \
  httpput \
  httpput-postfields \
  https \
  httpsig \
  imap-append \
  imap-authzid \
  imap-copy \
  imap-create \
  imap-delete \
  imap-examine \
  imap-fetch \
  imap-list \
  imap-lsub \
  imap-multi \
  imap-noop \
  imap-search \
  imap-ssl \
  imap-store \
  imap-tls \
  imap-upload-flags \
  interface \
  ipv6 \
  keepalive \
  limit-rate \
  localport \
  log_failed_transfers \
  maxconnects \
  maxfilesize \
  mime-cb \
  mime-options \
  multi-app \
  multi-debugcallback \
  multi-double \
  multi-formadd \
  multi-handles \
  multi-info \
  multi-legacy \
  multi-network-changed \
  multi-notify \
  multi-options \
  multi-post \
  multi-single \
  multi-waitfds \
  nagle \
  netrc \
  parseurl \
  path-as-is \
  persistent \
  pinnedpublickey \
  pop3-authzid \
  pop3-dele \
  pop3-list \
  pop3-multi \
  pop3-noop \
  pop3-retr \
  pop3-ssl \
  pop3-stat \
  pop3-tls \
  pop3-top \
  pop3-uidl \
  post-callback \
  postinmemory \
  postit2 \
  postit2-formadd \
  postredir \
  prereq \
  progressfunc \
  protofeats \
  proxy-auth \
  proxy-ftp \
  proxy-preproxy \
  proxy-tls-blob \
  proxy-tls-ciphers \
  proxy-tls-clientcert \
  proxy-tls-verify \
  proxy-tunnel \
  range \
  resolve \
  resolver-start \
  resume \
  resume-offset \
  rtsp-interleave \
  rtsp-options \
  rtsp-stream \
  sendrecv \
  sepheaders \
  sftp-hostkey \
  sftp-hostkey-hash \
  sftp-keyauth \
  sftp-knownhosts \
  sftpget \
  sftpuploadresume \
  share \
  shared-connection-cache \
  simple \
  simplepost \
  simplessl \
  smtp-auth \
  smtp-authzid \
  smtp-expn \
  smtp-mail \
  smtp-mime \
  smtp-multi \
  smtp-ssl \
  smtp-tls \
  smtp-vrfy \
  sockopt \
  ssl-ctx-data \
  sslbackend \
  ssls-export \
  stderr-file \
  synctime \
  telnet \
  tftp \
  tls-ciphers \
  tls-issuercert-blob \
  tls-opts \
  tls-verify \
  trailer \
  unixsocket \
  url-dup \
  url2file \
  urlapi \
  websocket \
  websocket-cb \
  websocket-raw \
  websocket-updown \
  xoauth2-bearer

# These examples require external dependencies that may be available during
# the build.
COMPLICATED_MAY_BUILD = \
  cacertinmem.c \
  multi-uv.c \
  sessioninfo.c \
  threaded.c \
  usercertinmem.c

# These examples require external dependencies that may not be commonly
# available on POSIX systems, so do not bother attempting to compile them here.
COMPLICATED_EXAMPLES = \
  crawler.c \
  ephiperfifo.c \
  evhiperfifo.c \
  ghiper.c \
  hiperfifo.c \
  htmltidy.c \
  htmltitle.cpp \
  multi-event.c \
  smooth-gtk-thread.c \
  version-check.pl \
  xmlstream.c
