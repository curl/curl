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
import platform
import sys
from collections.abc import Generator
from pathlib import Path
from typing import Union

import pytest
from testenv.env import EnvConfig

sys.path.append(str(Path(__file__).resolve().parent))

from testenv import (
    Dante,
    Dnsd,
    Env,
    Httpd,
    Nghttpx,
    NghttpxFwd,
    NghttpxQuic,
    NghttpxTcp,
    Sshd,
)
from testenv.h2o import H2oProxy, H2oServer

log = logging.getLogger(__name__)


def pytest_report_header(config):
    # Env inits its base properties only once, we can report them here
    env = Env()
    report = [
        f"Testing curl {env.curl_version()}",
        f"  platform: {platform.platform()}",
        f"  curl: Version: {env.curl_version_string()}",
        f"  curl: Features: {env.curl_features_string()}",
        f"  curl: Protocols: {env.curl_protocols_string()}",
        f"  httpd: {env.httpd_version()}",
        f"  httpd-proxy: {env.httpd_version()}",
    ]
    if env.have_h3():
        report.extend([f"  nghttpx: {env.nghttpx_version()}"])
    if env.have_h2o():
        report.extend([f"  h2o: {env.h2o_version()}"])
    if env.has_caddy():
        report.extend([f"  Caddy: {env.caddy_version()}"])
    if env.has_sshd():
        report.extend([f"  sshd: {env.sshd_version()}"])
    if env.has_vsftpd():
        report.extend([f"  VsFTPD: {env.vsftpd_version()}"])
    buildinfo_fn = Path(env.build_dir) / "buildinfo.txt"
    if buildinfo_fn.exists():
        with buildinfo_fn.open("r") as file_in:
            for line in file_in:
                line = line.strip()
                if line and not line.startswith("#"):
                    report.extend([line])
    return "\n".join(report)


@pytest.fixture(scope="session")
def env_config(pytestconfig, testrun_uid, worker_id) -> EnvConfig:
    return EnvConfig(
        pytestconfig=pytestconfig, testrun_uid=testrun_uid, worker_id=worker_id
    )


@pytest.fixture(scope="session", autouse=True)
def env(pytestconfig, env_config) -> Env:
    env = Env(pytestconfig=pytestconfig, env_config=env_config)
    level = logging.DEBUG if env.verbose > 0 else logging.INFO
    logging.getLogger("").setLevel(level=level)
    if not env.curl_has_protocol("http"):
        pytest.skip("curl built without HTTP support")
    if not env.curl_has_protocol("https"):
        pytest.skip("curl built without HTTPS support")
    if env.setup_incomplete():
        pytest.skip(env.incomplete_reason())

    env.setup()
    return env


@pytest.fixture(scope='session')
def danted(env: Env, httpd) -> Generator[Union[Dante, bool], None, None]:
    if Env.has_danted():
        danted = Dante(env=env)
        assert danted.initial_start()
        yield danted
        danted.stop()
    else:
        yield False


@pytest.fixture(scope='session', autouse=True)
def dnsd(env) -> Generator[Dnsd, None, None]:
    dnsd = Dnsd(env=env)
    assert dnsd.initial_start()
    yield dnsd
    dnsd.stop()


@pytest.fixture(scope="session")
def httpd(env: Env) -> Generator[Httpd, None, None]:
    httpd = Httpd(env=env)
    if not httpd.exists():
        pytest.skip(f"httpd not found: {env.httpd}")
    httpd.clear_logs()
    assert httpd.initial_start()
    yield httpd
    httpd.stop()


@pytest.fixture(scope="session")
def nghttpx(env: Env, httpd) -> Generator[Union[Nghttpx, bool], None, None]:
    nghttpx = NghttpxQuic(env=env)
    if nghttpx.exists() and nghttpx.supports_h3() and env.have_h3_curl():
        nghttpx.clear_logs()
        assert nghttpx.initial_start()
        yield nghttpx
        nghttpx.stop()
    else:
        yield False


@pytest.fixture(scope="session")
def nghttpx_tcp(env: Env, httpd) -> Generator[Union[Nghttpx, bool], None, None]:
    nghttpx = NghttpxTcp(env=env)
    if nghttpx.exists():
        nghttpx.clear_logs()
        assert nghttpx.initial_start()
        yield nghttpx
        nghttpx.stop()
    else:
        yield False


@pytest.fixture(scope="session")
def nghttpx_fwd(env: Env, httpd) -> Generator[Union[Nghttpx, bool], None, None]:
    nghttpx = NghttpxFwd(env=env)
    if nghttpx.exists():
        nghttpx.clear_logs()
        assert nghttpx.initial_start()
        yield nghttpx
        nghttpx.stop()
    else:
        yield False


@pytest.fixture(scope="session")
def sshd(env: Env) -> Generator[Union[Sshd, bool], None, None]:
    if env.has_sshd():
        sshd = Sshd(env=env)
        assert sshd.initial_start(), f"{sshd.dump_log()}"
        yield sshd
        sshd.stop()
    else:
        yield False


@pytest.fixture(scope="session")
def configures_httpd(env, httpd) -> Generator[bool, None, None]:
    # include this fixture as test parameter if the test configures httpd itself
    yield True


@pytest.fixture(scope="session")
def configures_nghttpx(env, httpd) -> Generator[bool, None, None]:
    # include this fixture as test parameter if the test configures nghttpx itself
    yield True


@pytest.fixture(autouse=True, scope="function")
def server_reset(request: pytest.FixtureRequest, env: Env, httpd: Httpd, nghttpx: Nghttpx):
    # make sure httpd is in default configuration when a test starts
    if "configures_httpd" not in request.node._fixtureinfo.argnames:
        httpd.reset_config()
        httpd.reload_if_config_changed()
    if (
        env.have_h3()
        and "nghttpx" in request.node._fixtureinfo.argnames
        and "configures_nghttpx" not in request.node._fixtureinfo.argnames
    ):
        nghttpx.reset_config()
        nghttpx.reload_if_config_changed()


@pytest.fixture(scope="session")
def h2o_server(env: Env) -> Generator[Union[H2oServer, bool], None, None]:
    h2o = H2oServer(env=env)
    if env.have_h2o():
        h2o.clear_logs()
        if not h2o.initial_start():
            h2o_logs = "\n".join(h2o.dump_logs())
            pytest.skip(f"h2o server failed to start\n{h2o_logs}")
        yield h2o
        h2o.kill()
    else:
        yield False


@pytest.fixture(scope="session")
def h2o_proxy(env: Env) -> Generator[Union[H2oProxy, bool], None, None]:
    h2o = H2oProxy(env=env)
    if env.have_h2o():
        h2o.clear_logs()
        if not h2o.initial_start():
            h2o_logs = "\n".join(h2o.dump_logs())
            pytest.skip(f"h2o proxy failed to start\n{h2o_logs}")
        yield h2o
        h2o.kill()
    else:
        yield False
