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
import socket
from collections.abc import Generator
from pathlib import Path
from threading import Thread
from typing import Union

import pytest
from testenv import CurlClient, Env

log = logging.getLogger(__name__)


class UDSFaker:

    def __init__(self, path: Union[str, Path]):
        self._uds_path = Path(path)
        self._done = False
        self._socket = None
        self._thread = None

    @property
    def path(self):
        return self._uds_path

    def start(self):
        def process():
            if self._socket is not None:
                self._socket.listen(1)
            self._process()

        try:
            self._uds_path.unlink(missing_ok=True)
        except OSError:
            if self._uds_path.exists():
                raise
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._socket.bind(str(self._uds_path))
        self._thread = Thread(target=process, daemon=True, args=[self])
        self._thread.start()

    def stop(self):
        self._done = True
        if self._socket is not None:
            self._socket.close()

    def _process(self):
        if self._socket is not None:
            while self._done is False:
                try:
                    c, _client_address = self._socket.accept()
                    try:
                        c.recv(16)
                        c.sendall(b"""HTTP/1.1 200 Ok
Server: UdsFaker
Content-Type: application/json
Content-Length: 19

{ "host": "faked" }""")
                    finally:
                        c.close()

                except OSError:
                    self._done = True


class TestUnix:

    @pytest.fixture(scope='class')
    @classmethod
    def uds_faker(cls, env: Env) -> Generator[UDSFaker, None, None]:
        uds_path = env.gen_dir / 'uds_11.sock'
        faker = UDSFaker(path=uds_path)
        faker.start()
        yield faker
        faker.stop()

    # download http: via Unix socket
    def test_11_01_unix_connect_http(self, env: Env, httpd, uds_faker):
        curl = CurlClient(env=env)
        url = f'http://{env.domain1}:{env.http_port}/data.json'
        r = curl.http_download(urls=[url], with_stats=True,
                               extra_args=[
                                 '--unix-socket', uds_faker.path,
                               ])
        r.check_response(count=1, http_status=200)
        assert r.stats[0]['remote_port'] == -1, f'{r.dump_logs()}'
        assert r.stats[0]['local_port'] == -1, f'{r.dump_logs()}'

    # download https: via Unix socket
    @pytest.mark.skipif(condition=not Env.have_ssl_curl(), reason="curl without SSL")
    def test_11_02_unix_connect_http(self, env: Env, httpd, uds_faker):
        curl = CurlClient(env=env)
        url = f'https://{env.domain1}:{env.https_port}/data.json'
        r = curl.http_download(urls=[url], with_stats=True,
                               extra_args=[
                                 '--unix-socket', uds_faker.path,
                               ])
        r.check_response(exitcode=35, http_status=None)
        assert r.stats[0]['remote_port'] == -1, f'{r.dump_logs()}'
        assert r.stats[0]['local_port'] == -1, f'{r.dump_logs()}'

    # download HTTP/3 via Unix socket
    @pytest.mark.skipif(condition=not Env.have_h3(), reason='h3 not supported')
    def test_11_03_unix_connect_quic(self, env: Env, httpd, uds_faker):
        curl = CurlClient(env=env)
        url = f'https://{env.domain1}:{env.https_port}/data.json'
        r = curl.http_download(urls=[url], with_stats=True,
                               alpn_proto='h3',
                               extra_args=[
                                 '--unix-socket', uds_faker.path,
                               ])
        r.check_response(exitcode=96, http_status=None)
        assert r.stats[0]['remote_port'] == -1, f'{r.dump_logs()}'
        assert r.stats[0]['local_port'] == -1, f'{r.dump_logs()}'

    # download http: via Unix socket, ignore proxy args
    def test_11_04_unix_connect_http(self, env: Env, httpd, uds_faker):
        curl = CurlClient(env=env)
        url = f'http://{env.domain1}:{env.http_port}/data.json'
        xargs = curl.get_proxy_args(proto='http/1.1', use_ip=True, proxys=False)
        xargs.extend([
            '--unix-socket', uds_faker.path,
        ])
        r = curl.http_download(urls=[url], with_stats=True, extra_args=xargs)
        r.check_response(count=1, http_status=200)
        assert r.stats[0]['remote_port'] == -1, f'{r.dump_logs()}'
        assert r.stats[0]['local_port'] == -1, f'{r.dump_logs()}'
