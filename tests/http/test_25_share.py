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
import logging
import re

import pytest
from testenv import Env, LocalClient

log = logging.getLogger(__name__)


class TestShare:

    MULTI_THREADS = 4
    EASY_THREADS = 2
    COUNT = 30  # transfers per thread

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env, httpd):
        env.make_data_file(indir=httpd.docs_dir, fname="data-10k", fsize=10 * 1024)

    def run_share_threads(self, env: Env, proto, extra_args, count=COUNT):
        port = env.port_for(proto)
        url = f'https://{env.domain1}:{port}/data-10k'
        client = LocalClient(name='cli_share_threads', env=env)
        if not client.exists():
            pytest.skip(f'example client not built: {client.name}')
        r = client.run(args=[
             '-t', f'{self.MULTI_THREADS}',
             '-e', f'{self.EASY_THREADS}',
             '-m', '4',
             '-n', f'{count}',
             '-C', env.ca.cert_file,
             '-r', f'{env.domain1}:{port}:127.0.0.1',
        ] + extra_args + ['-V', proto, url])
        # ThreadSanitizer reports and debug assertions end up here as well
        r.check_exit_code(0)
        if 'no thread support' in r.stdout:
            pytest.skip('libcurl built without thread support')
        m = re.search(r'transfers=(\d+) failed=(\d+) connects=(\d+) upkeeps=(\d+) '
                      r'connect_only=(\d+)', r.stdout)
        assert m, f'no summary in output: {r.stdout}'
        return [int(x) for x in m.groups()]

    # Transfers in several threads use the connection pool of one share.
    # Each thread has its own multi or easy handle.
    @pytest.mark.parametrize("proto", Env.http_protos())
    def test_25_01_share_conns_threads(self, env: Env, httpd, nghttpx, proto):
        transfers, failed, connects, _, _ = self.run_share_threads(env, proto, [])
        total = (self.MULTI_THREADS + self.EASY_THREADS) * self.COUNT
        assert transfers == total
        assert failed == 0
        # connections were reused
        assert connects < total

    # The same, while one more thread does upkeep on the shared pool.
    @pytest.mark.parametrize("proto", Env.http_protos())
    def test_25_02_share_conns_threads_upkeep(self, env: Env, httpd, nghttpx, proto):
        transfers, failed, connects, upkeeps, _ = self.run_share_threads(env, proto, ['-u'])
        # the upkeep thread does one transfer as well
        total = (self.MULTI_THREADS + self.EASY_THREADS) * self.COUNT + 1
        assert transfers == total
        assert failed == 0
        assert connects < total
        if env.curl_has_feature('threadsafe'):
            assert upkeeps > 0

    # Some transfers of the multi handles are connect-only. Their connections
    # are not returned to the pool for reuse: they are closed when the easy
    # handle is removed from its multi handle, from outside of the pool.
    # More transfers than in the other cases: a close that runs into another
    # thread using the pool is less frequent than the reuse of a connection.
    @pytest.mark.parametrize("proto", Env.http_protos())
    def test_25_03_share_conns_threads_connect_only(self, env: Env, httpd, nghttpx, proto):
        count = 5 * self.COUNT
        transfers, failed, _, _, connect_only = self.run_share_threads(env, proto, ['-c'], count)
        total = (self.MULTI_THREADS + self.EASY_THREADS) * count
        assert transfers == total
        assert failed == 0
        assert connect_only > 0
