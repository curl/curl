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
import socket
import subprocess
import time

import pytest
from testenv import CurlClient, Env
from testenv.ports import alloc_ports_and_do


@pytest.mark.skipif(condition=not Env.curl_uses_lib('openssl'),
                    reason="checks OpenSSL trace output")
@pytest.mark.skipif(condition=not Env.curl_is_verbose(),
                    reason="needs curl verbose strings")
class TestHRR:

    # s_server accepting only P-256: an X25519 key share gets a
    # HelloRetryRequest
    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def hrr_port(cls, env):
        creds = env.get_credentials(env.domain1)
        procs = []

        def startup(ports):
            procs.append(ports['hrr'])
            procs.append(subprocess.Popen(args=[
                env.CONFIG.openssl, 's_server', '-www', '-tls1_3',
                '-groups', 'P-256', '-accept', f'{ports["hrr"]}',
                '-cert', creds.cert_file, '-key', creds.pkey_file,
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            env.update_ports(ports)
            return True

        assert alloc_ports_and_do({'hrr': socket.SOCK_STREAM}, startup,
                                  env.gen_root, max_tries=3)
        port, proc = procs
        end = time.monotonic() + 5
        while True:
            try:
                socket.create_connection(('127.0.0.1', port), 1).close()
                break
            except OSError:
                assert time.monotonic() < end, 's_server did not start'
                time.sleep(0.1)
        yield port
        proc.terminate()

    # the trust store must be loaded before the first ClientHello is sent
    def test_25_01_store_before_hello(self, env: Env, hrr_port):
        curl = CurlClient(env=env)
        r = curl.run_direct(args=[
            '-v', '--curves', 'X25519:P-256', '--cacert', env.ca.cert_file,
            '--resolve', f'{env.domain1}:{hrr_port}:127.0.0.1',
            f'https://{env.domain1}:{hrr_port}/'
        ])
        # only the handshake matters, s_server may end the response
        # without a close_notify
        assert 'SSL connection using' in r.stderr, r.stderr
        lines = r.trace_lines
        ca = [i for i, line in enumerate(lines) if 'CAfile:' in line]
        hello = [i for i, line in enumerate(lines)
                 if '(OUT), TLS handshake, Client hello' in line]
        assert len(hello) == 2, f'expected a HelloRetryRequest:\n{r.stderr}'
        assert ca and ca[0] < hello[0], f'store loaded late:\n{r.stderr}'
