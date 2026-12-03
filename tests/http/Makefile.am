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

TESTENV =                               \
  testenv/__init__.py                   \
  testenv/caddy.py                      \
  testenv/certs.py                      \
  testenv/client.py                     \
  testenv/curl.py                       \
  testenv/dnsd.py                       \
  testenv/dante.py                      \
  testenv/env.py                        \
  testenv/h2o.py                        \
  testenv/httpd.py                      \
  testenv/mitm.py                       \
  testenv/mod_curltest/mod_curltest.c   \
  testenv/nghttpx.py                    \
  testenv/ports.py                      \
  testenv/sshd.py                       \
  testenv/vsftpd.py                     \
  testenv/wsserver.py                   \
  testenv/ws_4frames_server.py          \
  testenv/ws_dl_server.py               \
  testenv/ws_echo_server.py

EXTRA_DIST =             \
  CMakeLists.txt         \
  conftest.py            \
  requirements.txt       \
  scorecard.py           \
  test_01_basic.py       \
  test_02_download.py    \
  test_03_goaway.py      \
  test_04_stuttered.py   \
  test_05_errors.py      \
  test_06_eyeballs.py    \
  test_07_upload.py      \
  test_08_caddy.py       \
  test_09_push.py        \
  test_10_proxy.py       \
  test_11_unix.py        \
  test_12_reuse.py       \
  test_13_proxy_auth.py  \
  test_14_auth.py        \
  test_15_tracing.py     \
  test_16_info.py        \
  test_17_ssl_use.py     \
  test_18_methods.py     \
  test_19_shutdown.py    \
  test_20_websockets.py  \
  test_21_resolve.py     \
  test_22_httpsrr.py     \
  test_23_ech.py         \
  test_24_ocsp.py        \
  test_25_split.py       \
  test_30_vsftpd.py      \
  test_31_vsftpds.py     \
  test_32_ftps_vsftpd.py \
  test_40_socks.py       \
  test_50_scp.py         \
  test_51_sftp.py        \
  test_60_h3_proxy.py    \
  $(TESTENV)

clean-local:
	rm -rf ./*.pyc __pycache__
	rm -rf gen

check: libtests

libtests:
	@(cd ../libtest && $(MAKE) check)
