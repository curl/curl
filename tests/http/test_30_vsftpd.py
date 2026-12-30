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
import contextlib
import difflib
import filecmp
import logging
import os
import shutil
import socket
import threading
import time

import pytest
from testenv import CurlClient, Env, LocalClient, VsFTPD

log = logging.getLogger(__name__)


@pytest.mark.skipif(condition=not Env.has_vsftpd(), reason="missing vsftpd")
class TestVsFTPD:

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def vsftpd(cls, env):
        vsftpd = VsFTPD(env=env)
        assert vsftpd.initial_start()
        yield vsftpd
        vsftpd.stop()

    @classmethod
    def _make_docs_file(cls, docs_dir: str, fname: str, fsize: int):
        fpath = os.path.join(docs_dir, fname)
        data1k = 1024*'x'
        flen = 0
        with open(fpath, 'w') as fd:
            fd.write(f'{fname}--->\n')
            while flen < fsize:
                fd.write(data1k)
                flen += len(data1k)
            fd.write(f'<---{fname}\n')
        return flen

    @pytest.fixture(autouse=True, scope='class')
    @classmethod
    def _class_scope(cls, env, vsftpd):
        if os.path.exists(vsftpd.docs_dir):
            shutil.rmtree(vsftpd.docs_dir)
        if not os.path.exists(vsftpd.docs_dir):
            os.makedirs(vsftpd.docs_dir)
        cls._make_docs_file(docs_dir=vsftpd.docs_dir, fname='data-0k', fsize=0)
        cls._make_docs_file(docs_dir=vsftpd.docs_dir, fname='data-1k', fsize=1024)
        cls._make_docs_file(docs_dir=vsftpd.docs_dir, fname='data-10k', fsize=10 * 1024)
        cls._make_docs_file(docs_dir=vsftpd.docs_dir, fname='data-1m', fsize=1024 * 1024)
        cls._make_docs_file(docs_dir=vsftpd.docs_dir, fname='data-10m', fsize=10 * 1024 * 1024)
        env.make_data_file(indir=env.gen_dir, fname="upload-0k", fsize=0)
        env.make_data_file(indir=env.gen_dir, fname="upload-1k", fsize=1024)
        env.make_data_file(indir=env.gen_dir, fname="upload-100k", fsize=100 * 1024)
        env.make_data_file(indir=env.gen_dir, fname="upload-1m", fsize=1024 * 1024)

    def test_30_01_list_dir(self, env: Env, vsftpd: VsFTPD):
        curl = CurlClient(env=env)
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/'
        r = curl.ftp_get(urls=[url], with_stats=True)
        r.check_stats(count=1, http_status=226)
        with open(os.path.join(curl.run_dir, 'download_#1.data')) as fd:
            lines = fd.readlines()
        assert len(lines) == 5, f'list: {lines}'
        r.check_stats_timelines()

    # download 1 file, no SSL
    @pytest.mark.parametrize("docname", [
        'data-0k', 'data-1k', 'data-1m', 'data-10m'
    ])
    def test_30_02_download_1(self, env: Env, vsftpd: VsFTPD, docname):
        curl = CurlClient(env=env)
        srcfile = os.path.join(vsftpd.docs_dir, f'{docname}')
        count = 1
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/{docname}?[0-{count-1}]'
        r = curl.ftp_get(urls=[url], with_stats=True)
        r.check_stats(count=count, http_status=226)
        self.check_downloads(curl, srcfile, count)
        r.check_stats_timelines()

    @pytest.mark.parametrize("docname", [
        'data-0k', 'data-1k', 'data-1m', 'data-10m'
    ])
    def test_30_03_download_10_serial(self, env: Env, vsftpd: VsFTPD, docname):
        curl = CurlClient(env=env)
        srcfile = os.path.join(vsftpd.docs_dir, f'{docname}')
        count = 10
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/{docname}?[0-{count-1}]'
        r = curl.ftp_get(urls=[url], with_stats=True)
        r.check_stats(count=count, http_status=226)
        self.check_downloads(curl, srcfile, count)
        assert r.total_connects == count + 1, 'should reuse the control conn'
        r.check_stats_timelines()

    @pytest.mark.parametrize("docname", [
        'data-0k', 'data-1k', 'data-1m', 'data-10m'
    ])
    def test_30_04_download_10_parallel(self, env: Env, vsftpd: VsFTPD, docname):
        curl = CurlClient(env=env)
        srcfile = os.path.join(vsftpd.docs_dir, f'{docname}')
        count = 10
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/{docname}?[0-{count-1}]'
        r = curl.ftp_get(urls=[url], with_stats=True, extra_args=[
            '--parallel'
        ])
        r.check_stats(count=count, http_status=226)
        self.check_downloads(curl, srcfile, count)
        assert r.total_connects > count + 1, 'should have used several control conns'
        r.check_stats_timelines()

    @pytest.mark.parametrize("docname", [
        'upload-0k', 'upload-1k', 'upload-100k', 'upload-1m'
    ])
    def test_30_05_upload_1(self, env: Env, vsftpd: VsFTPD, docname):
        curl = CurlClient(env=env)
        srcfile = os.path.join(env.gen_dir, docname)
        dstfile = os.path.join(vsftpd.docs_dir, docname)
        self._rmf(dstfile)
        count = 1
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/'
        r = curl.ftp_upload(urls=[url], fupload=f'{srcfile}', with_stats=True)
        r.check_stats(count=count, http_status=226)
        self.check_upload(env, vsftpd, docname=docname)
        r.check_stats_timelines()

    def _rmf(self, path):
        if os.path.exists(path):
            os.remove(path)

    # check with `tcpdump` if curl causes any TCP RST packets
    @pytest.mark.skipif(condition=not Env.tcpdump(), reason="tcpdump not available")
    @pytest.mark.skipif(condition=not Env.curl_is_debug(), reason="needs curl debug")
    @pytest.mark.skipif(condition=not Env.curl_is_verbose(), reason="needs curl verbose strings")
    def test_30_06_shutdown_download(self, env: Env, vsftpd: VsFTPD):
        docname = 'data-1k'
        curl = CurlClient(env=env)
        count = 1
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/{docname}?[0-{count-1}]'
        r = curl.ftp_get(urls=[url], with_stats=True, with_tcpdump=True)
        r.check_stats(count=count, http_status=226)
        assert r.tcpdump
        # vsftp closes control connection without niceties,
        # look only at ports from DATA connection.
        data_ports = vsftpd.get_data_ports(r)
        assert len(data_ports), f'unable to find FTP data port connected to\n{r.dump_logs()}'
        assert len(r.tcpdump.get_rsts(port_pairs=data_ports)) == 0, 'Unexpected TCP RST packets'

    # check with `tcpdump` if curl causes any TCP RST packets
    @pytest.mark.skipif(condition=not Env.tcpdump(), reason="tcpdump not available")
    @pytest.mark.skipif(condition=not Env.curl_is_debug(), reason="needs curl debug")
    @pytest.mark.skipif(condition=not Env.curl_is_verbose(), reason="needs curl verbose strings")
    def test_30_07_shutdown_upload(self, env: Env, vsftpd: VsFTPD):
        docname = 'upload-1k'
        curl = CurlClient(env=env)
        srcfile = os.path.join(env.gen_dir, docname)
        dstfile = os.path.join(vsftpd.docs_dir, docname)
        self._rmf(dstfile)
        count = 1
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/'
        r = curl.ftp_upload(urls=[url], fupload=f'{srcfile}', with_stats=True, with_tcpdump=True)
        r.check_stats(count=count, http_status=226)
        assert r.tcpdump
        # vsftp closes control connection without niceties,
        # look only at ports from DATA connection.
        data_ports = vsftpd.get_data_ports(r)
        assert len(data_ports), f'unable to find FTP data port connected to\n{r.dump_logs()}'
        assert len(r.tcpdump.get_rsts(port_pairs=data_ports)) == 0, 'Unexpected TCP RST packets'

    def test_30_08_active_download(self, env: Env, vsftpd: VsFTPD):
        docname = 'data-10k'
        curl = CurlClient(env=env)
        srcfile = os.path.join(vsftpd.docs_dir, f'{docname}')
        count = 1
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/{docname}?[0-{count-1}]'
        r = curl.ftp_get(urls=[url], with_stats=True, extra_args=[
            '--ftp-port', '127.0.0.1'
        ])
        r.check_stats(count=count, http_status=226)
        self.check_downloads(curl, srcfile, count)
        r.check_stats_timelines()

    def test_30_09_active_up_file(self, env: Env, vsftpd: VsFTPD):
        docname = 'upload-1k'
        curl = CurlClient(env=env)
        srcfile = os.path.join(env.gen_dir, docname)
        dstfile = os.path.join(vsftpd.docs_dir, docname)
        self._rmf(dstfile)
        count = 1
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/'
        r = curl.ftp_upload(urls=[url], fupload=f'{srcfile}', with_stats=True, extra_args=[
            '--ftp-port', '127.0.0.1'
        ])
        r.check_stats(count=count, http_status=226)
        self.check_upload(env, vsftpd, docname=docname)
        r.check_stats_timelines()

    def test_30_10_active_up_ascii(self, env: Env, vsftpd: VsFTPD):
        docname = 'upload-1k'
        curl = CurlClient(env=env)
        srcfile = os.path.join(env.gen_dir, docname)
        dstfile = os.path.join(vsftpd.docs_dir, docname)
        self._rmf(dstfile)
        count = 1
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/'
        r = curl.ftp_upload(urls=[url], fupload=f'{srcfile}', with_stats=True, extra_args=[
            '--ftp-port', '127.0.0.1', '--use-ascii'
        ])
        r.check_stats(count=count, http_status=226)
        self.check_upload(env, vsftpd, docname=docname, binary=False)
        r.check_stats_timelines()

    def test_30_11_download_non_existing(self, env: Env, vsftpd: VsFTPD):
        curl = CurlClient(env=env)
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/does-not-exist'
        r = curl.ftp_get(urls=[url], with_stats=True)
        r.check_exit_code(78)
        r.check_stats(count=1, exitcode=78)
        r.check_stats_timelines()

    def test_30_12_upload_eprt(self, env: Env, vsftpd: VsFTPD):
        docname = 'test_30_12'
        dstfile = os.path.join(vsftpd.docs_dir, docname)
        self._rmf(dstfile)
        client = LocalClient(name='cli_ftp_upload', env=env)
        if not client.exists():
            pytest.skip(f'example client not built: {client.name}')
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/{docname}'
        r = client.run(args=['-r', f'{env.ftp_domain}:{vsftpd.port}:127.0.0.1', url])
        r.check_exit_code(0)
        assert os.path.exists(dstfile), f'{r.dump_logs()}'

    @pytest.mark.skipif(condition=not Env.curl_is_debug(), reason="needs curl debug")
    def test_30_13_wildcard(self, env: Env, vsftpd: VsFTPD):
        run_env = os.environ.copy()
        run_env['CURL_DBG_FTP_WILDCARD'] = '1'
        curl = CurlClient(env=env, run_env=run_env)
        url = f'ftp://{env.ftp_domain}:{vsftpd.port}/data*0k'
        r = curl.ftp_get(urls=[url], with_stats=True)
        r.check_stats(count=1, http_status=0)
        reffile = os.path.join(env.gen_dir, 'test-30-13.reference')
        with open(reffile, "w") as fd:
            with open(os.path.join(vsftpd.docs_dir, 'data-0k')) as fd2:
                fd.writelines(fd2.readlines())
            with open(os.path.join(vsftpd.docs_dir, 'data-10k')) as fd2:
                fd.writelines(fd2.readlines())
        dfile = os.path.join(curl.run_dir, 'download_#1.data')
        self.check_download(reffile, dfile)

    # The server connects back some time after its 150 reply. The second LIST
    # is sent without a TYPE before it. That 150 goes out with the reply to
    # EPRT, so that curl always has it already when it sends the LIST.
    def test_30_14_active_late_connect(self, env: Env):
        replies = {
            'USER': b'331 password\r\n',
            'PASS': b'230 logged in\r\n',
            'PWD': b'257 "/"\r\n',
            'CWD': b'250 ok\r\n',
            'EPRT': b'200 ok\r\n',
            'TYPE': b'200 ok\r\n',
            'LIST': b'150 listing\r\n',
            'QUIT': b'221 bye\r\n',
        }
        seen = []

        def serve(server):
            # the client may go away when the test fails
            with contextlib.suppress(OSError):
                conn, _ = server.accept()
                with conn, conn.makefile('rb') as cmds:
                    conn.sendall(b'220 hello\r\n')
                    for line in cmds:
                        cmd, _, arg = line.decode().strip().partition(' ')
                        reply = replies.get(cmd, b'500 unknown\r\n')
                        again = 'LIST' in seen
                        seen.append(cmd)
                        if cmd == 'EPRT':
                            port = int(arg.split('|')[3])
                            if again:
                                reply += replies['LIST']
                        if cmd != 'LIST' or not again:
                            conn.sendall(reply)
                        if cmd == 'LIST':
                            time.sleep(.2)
                            with socket.create_connection(('127.0.0.1', port)) as dconn:
                                dconn.sendall(b'data-1k\r\n')
                            conn.sendall(b'226 done\r\n')

        with socket.create_server(('127.0.0.1', 0)) as server:
            server.settimeout(Env.SERVER_TIMEOUT)
            t = threading.Thread(target=serve, daemon=True, args=[server])
            t.start()
            curl = CurlClient(env=env)
            url = f'ftp://127.0.0.1:{server.getsockname()[1]}/[0-1]/'
            r = curl.ftp_get(urls=[url], with_stats=True, extra_args=[
                '--ftp-port', '127.0.0.1'
            ])
            t.join(timeout=10)
        r.check_stats(count=2, http_status=226)
        assert seen.count('TYPE') == 1, f'commands: {seen}'
        for i in range(2):
            with open(curl.download_file(i)) as fd:
                assert fd.readlines() == ['data-1k\n'], f'listing {i}\n{r.dump_logs()}'

    def check_downloads(self, client, srcfile: str, count: int,
                        complete: bool = True):
        for i in range(count):
            dfile = client.download_file(i)
            self.check_download(srcfile, dfile, complete)

    def check_download(self, reffile: str, dfile: str, complete: bool = True):
        assert os.path.exists(dfile)
        if complete and not filecmp.cmp(reffile, dfile, shallow=False):
            with open(reffile) as fa, open(dfile) as fb:
                a = fa.readlines()
                b = fb.readlines()
            diff = "".join(difflib.unified_diff(a=a, b=b,
                                                fromfile=reffile,
                                                tofile=dfile,
                                                n=1))
            assert False, f'download {dfile} differs:\n{diff}'

    def check_upload(self, env, vsftpd: VsFTPD, docname, binary=True):
        srcfile = os.path.join(env.gen_dir, docname)
        dstfile = os.path.join(vsftpd.docs_dir, docname)
        assert os.path.exists(srcfile)
        assert os.path.exists(dstfile)
        if not filecmp.cmp(srcfile, dstfile, shallow=False):
            with open(srcfile) as fa, open(dstfile) as fb:
                a = fa.readlines()
                b = fb.readlines()
            diff = "".join(difflib.unified_diff(a=a, b=b,
                                                fromfile=srcfile,
                                                tofile=dstfile,
                                                n=1))
            assert not binary and len(diff) == 0, f'upload {dstfile} differs:\n{diff}'
