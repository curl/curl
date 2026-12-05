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

import pytest
from testenv import CurlClient, Env

log = logging.getLogger(__name__)


@pytest.mark.skipif(condition=not Env.curl_uses_lib('openssl'),
                    reason="needs curl built with OpenSSL")
@pytest.mark.skipif(condition=not Env.curl_lib_version_at_least('openssl', '3.5.0'),
                    reason="needs OpenSSL 3.5+ for ML-KEM groups in curl")
@pytest.mark.skipif(condition=not Env.curl_is_verbose(),
                    reason="needs curl verbose strings")
class TestPQGroups:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env):
        # probing httpd starts a server and generates a certificate,
        # so it is done here, once the cheap skip checks on the class
        # have passed, instead of while the module is collected
        if not Env.have_httpd_pq_groups():
            pytest.skip('needs httpd/mod_ssl offering X25519MLKEM768')

    # the post-quantum hybrid group under test and a classical one
    PQ_GROUP = 'X25519MLKEM768'
    CLASSIC_GROUP = 'X25519'

    # further ML-KEM groups OpenSSL 3.5 offers, none of which a
    # default curl offers with that OpenSSL (measured with
    # 3.5.9): each needs an explicit --curves selection (see
    # the test_25_06+ cases below)
    PQ_GROUP_P256 = 'SecP256r1MLKEM768'
    PQ_GROUP_P384 = 'SecP384r1MLKEM1024'
    PQ_GROUP_PURE = 'MLKEM1024'

    def _set_server_groups(self, httpd, groups):
        # restrict the groups the server offers to the given list.
        # Pin these cases to TLS 1.3.
        httpd.set_extra_config('base', [
            'SSLProtocol TLSv1.3',
            f'SSLOpenSSLConfCmd Groups {groups}',
        ])
        httpd.reload_if_config_changed()

    # a server offering only the PQ hybrid group must be usable by a
    # default curl, negotiating exactly that group
    def test_25_01_hybrid_default(self, env: Env, httpd, configures_httpd):
        self._set_server_groups(httpd, self.PQ_GROUP)
        proto = 'http/1.1'
        curl = CurlClient(env=env)
        url = f'https://{env.authority_for(env.domain1, proto)}/curltest/sslinfo'
        r = curl.http_get(url=url, alpn_proto=proto)
        assert r.exit_code == 0, r.dump_logs()
        assert r.json['HTTPS'] == 'on', r.dump_logs()
        assert r.json['SSL_PROTOCOL'] == 'TLSv1.3', r.dump_logs()
        self._assert_group(r, self.PQ_GROUP)

    # a server offering only a classical group must still be usable by
    # a default curl, connecting with that group
    def test_25_02_classic_only(self, env: Env, httpd, configures_httpd):
        self._set_server_groups(httpd, self.CLASSIC_GROUP)
        proto = 'http/1.1'
        curl = CurlClient(env=env)
        url = f'https://{env.authority_for(env.domain1, proto)}/curltest/sslinfo'
        r = curl.http_get(url=url, alpn_proto=proto)
        assert r.exit_code == 0, r.dump_logs()
        assert r.json['HTTPS'] == 'on', r.dump_logs()
        assert r.json['SSL_PROTOCOL'] == 'TLSv1.3', r.dump_logs()
        self._assert_group(r, self.CLASSIC_GROUP)

    # a server offering only the PQ hybrid group must reject a curl
    # that restricts itself to a classical group via --curves, while
    # accepting the same server with the PQ group selected (positive
    # control in the same test, so a dead server cannot pass this)
    def test_25_03_hybrid_rejected_by_curves(self, env: Env, httpd, configures_httpd):
        self._set_server_groups(httpd, self.PQ_GROUP)
        proto = 'http/1.1'
        curl = CurlClient(env=env)
        url = f'https://{env.authority_for(env.domain1, proto)}/curltest/sslinfo'
        r = curl.http_get(url=url, alpn_proto=proto, extra_args=[
            '--curves', self.PQ_GROUP
        ])
        assert r.exit_code == 0, r.dump_logs()
        self._assert_group(r, self.PQ_GROUP)
        r = curl.http_get(url=url, alpn_proto=proto, extra_args=[
            '--curves', self.CLASSIC_GROUP
        ])
        # CURLE_SSL_CONNECT_ERROR: a group mismatch makes the server
        # abort the handshake; verified against both OpenSSL s_server
        # and httpd/mod_ssl (exit 35 in both cases)
        assert r.exit_code == 35, r.dump_logs()

    # a server offering only the PQ hybrid group must accept a curl
    # that explicitly selects that group via --curves
    def test_25_04_hybrid_via_curves(self, env: Env, httpd, configures_httpd):
        self._set_server_groups(httpd, self.PQ_GROUP)
        proto = 'http/1.1'
        curl = CurlClient(env=env)
        url = f'https://{env.authority_for(env.domain1, proto)}/curltest/sslinfo'
        r = curl.http_get(url=url, alpn_proto=proto, extra_args=[
            '--curves', self.PQ_GROUP
        ])
        assert r.exit_code == 0, r.dump_logs()
        assert r.json['HTTPS'] == 'on', r.dump_logs()
        assert r.json['SSL_PROTOCOL'] == 'TLSv1.3', r.dump_logs()
        self._assert_group(r, self.PQ_GROUP)

    # a server offering the PQ hybrid group and a classical one,
    # but preferring the classical one (the first '/'-separated
    # tuple in the group list wins the server's preference): a
    # default curl negotiates the classical group, and so does a
    # curl that lists the hybrid group first, while a curl
    # restricted to the hybrid group still gets it
    def test_25_05_server_prefers_classical(self, env: Env, httpd, configures_httpd):
        self._set_server_groups(httpd,
                                f'{self.CLASSIC_GROUP}/{self.PQ_GROUP}')
        proto = 'http/1.1'
        curl = CurlClient(env=env)
        url = f'https://{env.authority_for(env.domain1, proto)}/curltest/sslinfo'
        r = curl.http_get(url=url, alpn_proto=proto)
        assert r.exit_code == 0, r.dump_logs()
        assert r.json['HTTPS'] == 'on', r.dump_logs()
        assert r.json['SSL_PROTOCOL'] == 'TLSv1.3', r.dump_logs()
        self._assert_group(r, self.CLASSIC_GROUP)
        r = curl.http_get(url=url, alpn_proto=proto, extra_args=[
            '--curves', f'{self.PQ_GROUP}:{self.CLASSIC_GROUP}'
        ])
        assert r.exit_code == 0, r.dump_logs()
        assert r.json['HTTPS'] == 'on', r.dump_logs()
        assert r.json['SSL_PROTOCOL'] == 'TLSv1.3', r.dump_logs()
        self._assert_group(r, self.CLASSIC_GROUP)
        r = curl.http_get(url=url, alpn_proto=proto, extra_args=[
            '--curves', self.PQ_GROUP
        ])
        assert r.exit_code == 0, r.dump_logs()
        assert r.json['HTTPS'] == 'on', r.dump_logs()
        assert r.json['SSL_PROTOCOL'] == 'TLSv1.3', r.dump_logs()
        self._assert_group(r, self.PQ_GROUP)

    # a server offering only SecP256r1MLKEM768 must reject a
    # default curl, since the group is not in OpenSSL 3.5's
    # default client offer, while a curl selecting it via
    # --curves connects with it (positive control first, so a
    # dead server cannot pass this)
    @pytest.mark.skipif(condition=not Env.curl_lib_version_before('openssl', '4.0.0'),
                        reason="pins the OpenSSL 3.5 default group list")
    def test_25_06_p256_hybrid_needs_curves(self, env: Env, httpd, configures_httpd):
        self._set_server_groups(httpd, self.PQ_GROUP_P256)
        proto = 'http/1.1'
        curl = CurlClient(env=env)
        url = f'https://{env.authority_for(env.domain1, proto)}/curltest/sslinfo'
        r = curl.http_get(url=url, alpn_proto=proto, extra_args=[
            '--curves', self.PQ_GROUP_P256
        ])
        assert r.exit_code == 0, r.dump_logs()
        assert r.json['HTTPS'] == 'on', r.dump_logs()
        assert r.json['SSL_PROTOCOL'] == 'TLSv1.3', r.dump_logs()
        self._assert_group(r, self.PQ_GROUP_P256)
        r = curl.http_get(url=url, alpn_proto=proto)
        # CURLE_SSL_CONNECT_ERROR: the default offer has no group
        # in common with the server, which aborts the handshake;
        # verified against OpenSSL s_server (exit 35)
        assert r.exit_code == 35, r.dump_logs()

    # a server offering only SecP384r1MLKEM1024 must reject a
    # default curl, since the group is not in OpenSSL 3.5's
    # default client offer, while a curl selecting it via
    # --curves connects with it (positive control first, so a
    # dead server cannot pass this)
    @pytest.mark.skipif(condition=not Env.curl_lib_version_before('openssl', '4.0.0'),
                        reason="pins the OpenSSL 3.5 default group list")
    def test_25_07_p384_hybrid_needs_curves(self, env: Env, httpd, configures_httpd):
        self._set_server_groups(httpd, self.PQ_GROUP_P384)
        proto = 'http/1.1'
        curl = CurlClient(env=env)
        url = f'https://{env.authority_for(env.domain1, proto)}/curltest/sslinfo'
        r = curl.http_get(url=url, alpn_proto=proto, extra_args=[
            '--curves', self.PQ_GROUP_P384
        ])
        assert r.exit_code == 0, r.dump_logs()
        assert r.json['HTTPS'] == 'on', r.dump_logs()
        assert r.json['SSL_PROTOCOL'] == 'TLSv1.3', r.dump_logs()
        self._assert_group(r, self.PQ_GROUP_P384)
        r = curl.http_get(url=url, alpn_proto=proto)
        # CURLE_SSL_CONNECT_ERROR: the default offer has no group
        # in common with the server, which aborts the handshake;
        # verified against OpenSSL s_server (exit 35)
        assert r.exit_code == 35, r.dump_logs()

    # a server offering only the pure ML-KEM group MLKEM1024,
    # without a classical component, must reject a default curl,
    # since the group is not in OpenSSL 3.5's default client
    # offer, while a curl selecting it via --curves connects
    # with it (positive control first, so a dead server cannot
    # pass this)
    @pytest.mark.skipif(condition=not Env.curl_lib_version_before('openssl', '4.0.0'),
                        reason="pins the OpenSSL 3.5 default group list")
    def test_25_08_pure_mlkem_needs_curves(self, env: Env, httpd, configures_httpd):
        self._set_server_groups(httpd, self.PQ_GROUP_PURE)
        proto = 'http/1.1'
        curl = CurlClient(env=env)
        url = f'https://{env.authority_for(env.domain1, proto)}/curltest/sslinfo'
        r = curl.http_get(url=url, alpn_proto=proto, extra_args=[
            '--curves', self.PQ_GROUP_PURE
        ])
        assert r.exit_code == 0, r.dump_logs()
        assert r.json['HTTPS'] == 'on', r.dump_logs()
        assert r.json['SSL_PROTOCOL'] == 'TLSv1.3', r.dump_logs()
        self._assert_group(r, self.PQ_GROUP_PURE)
        r = curl.http_get(url=url, alpn_proto=proto)
        # CURLE_SSL_CONNECT_ERROR: the default offer has no group
        # in common with the server, which aborts the handshake;
        # verified against OpenSSL s_server (exit 35)
        assert r.exit_code == 35, r.dump_logs()

    def _get_negotiated_group(self, r):
        # the OpenSSL backend reports the negotiated group in its
        # handshake summary, see Curl_ossl_report_handshake().
        # Compare case-insensitively and by whole field: the trace
        # spells the classical group 'x25519' (measured, OpenSSL
        # 3.5.9) while the hybrid is 'X25519MLKEM768', and a partial
        # match would confuse the two names.
        marker = 'SSL connection using '
        reports = [line.partition(marker)[2] for line in r.trace_lines
                   if marker in line]
        assert len(reports) == 1, r.dump_logs()
        fields = [field.strip() for field in reports[0].split('/')]
        assert len(fields) >= 3, r.dump_logs()
        return fields[2]

    def _assert_group(self, r, expected):
        group = self._get_negotiated_group(r)
        assert group is not None and \
            group.casefold() == expected.casefold(), r.dump_logs()
