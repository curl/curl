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
#
import filecmp
import logging
import os
import time

import pytest
from testenv import CurlClient, Env

log = logging.getLogger(__name__)

MB = 1024 * 1024

# with --http3-only a download is not split
PROTOS = [p for p in Env.http_protos() if p != 'h3']


# --split downloads from httpd. CURL_DBG_SPLIT makes a debug build split at
# the given offsets, so the number of parts and connections is known.
class TestSplit:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env, httpd):
        env.make_data_file(indir=httpd.docs_dir, fname="data-10m",
                           fsize=10 * MB)
        # httpd sends a weak ETag for a file changed within the last second,
        # and curl does not split without a strong one
        fpath = os.path.join(httpd.docs_dir, 'data-10m')
        mtime = time.time() - 60
        os.utime(fpath, (mtime, mtime))

    @staticmethod
    def _client(env, splits, undo=False, fail=False):
        run_env = os.environ.copy()
        run_env['CURL_DBG_SPLIT'] = splits
        if undo:
            run_env['CURL_DBG_SPLIT_UNDO'] = '1'
        if fail:
            run_env['CURL_DBG_SPLIT_FAIL'] = '1'
        return CurlClient(env=env, run_env=run_env)

    @staticmethod
    def _check_file(httpd, dfile):
        srcfile = os.path.join(httpd.docs_dir, 'data-10m')
        assert filecmp.cmp(srcfile, dfile, shallow=False), \
            f'{dfile} differs from {srcfile}'

    # three parts: each added part comes over a connection of its own, also
    # when the first transfer uses HTTP/2
    @pytest.mark.skipif(condition=not Env.curl_is_debug(),
                        reason="needs curl debug")
    @pytest.mark.parametrize("proto", PROTOS)
    def test_25_01_three_parts(self, env: Env, httpd, proto):
        curl = self._client(env, f'{1 * MB},{5 * MB}')
        url = f'https://{env.authority_for(env.domain1, proto)}/data-10m?[0-0]'
        r = curl.http_download(urls=[url], alpn_proto=proto,
                               extra_args=['--split'])
        r.check_response(http_status=200)
        assert r.stats[0]['num_connects'] == 3, r.dump_logs()
        assert r.stats[0]['size_download'] == 10 * MB, r.dump_logs()
        self._check_file(httpd, curl.download_file(0))

    # continue a download that has its first 2 MB with -C -
    @pytest.mark.skipif(condition=not Env.curl_is_debug(),
                        reason="needs curl debug")
    @pytest.mark.parametrize("proto", PROTOS)
    def test_25_02_resume(self, env: Env, httpd, proto):
        curl = self._client(env, f'{6 * MB}')
        authority = env.authority_for(env.domain1, proto)
        dfile = os.path.join(curl.run_dir, 'download.data')
        with open(os.path.join(httpd.docs_dir, 'data-10m'), 'rb') as src, \
                open(dfile, 'wb') as dst:
            dst.write(src.read(2 * MB))
        r = curl.run_direct(with_stats=True, args=[
            '--resolve', f'{authority}:127.0.0.1',
            '--cacert', env.ca.cert_file,
            CurlClient.ALPN_ARG[proto], '-v', '--split', '-C', '-',
            f'https://{authority}/data-10m'
        ])
        r.check_exit_code(0)
        assert r.stats[0]['http_code'] == 206, r.dump_logs()
        assert r.stats[0]['num_connects'] == 2, r.dump_logs()
        self._check_file(httpd, dfile)

    # two split downloads at the same time
    @pytest.mark.skipif(condition=not Env.curl_is_debug(),
                        reason="needs curl debug")
    @pytest.mark.parametrize("proto", PROTOS)
    def test_25_03_parallel(self, env: Env, httpd, proto):
        curl = self._client(env, f'{3 * MB},{7 * MB}')
        url = f'https://{env.authority_for(env.domain1, proto)}/data-10m?[0-1]'
        r = curl.http_download(urls=[url], alpn_proto=proto,
                               extra_args=['--split', '--parallel'])
        r.check_response(http_status=200, count=2)
        for i in range(2):
            self._check_file(httpd, curl.download_file(i))

    # a split download that saves nothing
    @pytest.mark.skipif(condition=not Env.curl_is_debug(),
                        reason="needs curl debug")
    @pytest.mark.parametrize("proto", PROTOS)
    def test_25_04_out_null(self, env: Env, httpd, proto):
        curl = self._client(env, f'{4 * MB}')
        url = f'https://{env.authority_for(env.domain1, proto)}/data-10m?[0-0]'
        r = curl.http_download(urls=[url], alpn_proto=proto, no_save=True,
                               extra_args=['--split'])
        r.check_response(http_status=200)
        assert r.stats[0]['num_connects'] == 2, r.dump_logs()
        assert r.stats[0]['size_download'] == 10 * MB, r.dump_logs()

    # each added part is given back to the transfer before it right away
    @pytest.mark.skipif(condition=not Env.curl_is_debug(),
                        reason="needs curl debug")
    @pytest.mark.parametrize("proto", PROTOS)
    def test_25_05_give_back(self, env: Env, httpd, proto):
        curl = self._client(env, f'{5 * MB}', undo=True)
        url = f'https://{env.authority_for(env.domain1, proto)}/data-10m?[0-0]'
        r = curl.http_download(urls=[url], alpn_proto=proto,
                               extra_args=['--split'])
        r.check_response(http_status=200)
        self._check_file(httpd, curl.download_file(0))

    # each added part fails once accepted: the transfer before it takes the
    # bytes back and the download succeeds
    @pytest.mark.skipif(condition=not Env.curl_is_debug(),
                        reason="needs curl debug")
    @pytest.mark.parametrize("proto", PROTOS)
    def test_25_06_take_back(self, env: Env, httpd, proto):
        curl = self._client(env, f'{5 * MB}', fail=True)
        url = f'https://{env.authority_for(env.domain1, proto)}/data-10m?[0-0]'
        r = curl.http_download(urls=[url], alpn_proto=proto,
                               extra_args=['--split'])
        r.check_response(http_status=200)
        self._check_file(httpd, curl.download_file(0))

    # without test settings: on this fast local link one connection is
    # enough, and the file must be right either way
    @pytest.mark.parametrize("proto", PROTOS)
    def test_25_07_plain(self, env: Env, httpd, proto):
        curl = CurlClient(env=env)
        url = f'https://{env.authority_for(env.domain1, proto)}/data-10m?[0-0]'
        r = curl.http_download(urls=[url], alpn_proto=proto,
                               extra_args=['--split'])
        r.check_response(http_status=200)
        self._check_file(httpd, curl.download_file(0))
