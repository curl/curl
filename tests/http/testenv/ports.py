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
from collections.abc import Callable
from pathlib import Path
from typing import Dict, List, Union

from filelock import FileLock

log = logging.getLogger(__name__)


def alloc_port_set(port_specs: Union[Dict[str, int], Dict[str, socket.SocketKind]]) -> Dict[str, int]:
    socks: List[socket.socket] = []
    ports = {}
    for name, ptype in port_specs.items():
        s = socket.socket(type=ptype)
        s.bind(('127.0.0.1', 0))
        ports[name] = s.getsockname()[1]
        socks.append(s)
    for s in socks:
        s.close()
    return ports


def alloc_ports_and_do(port_spec: Union[Dict[str, int], Dict[str, socket.SocketKind]],
                       do_func: Callable[[Dict[str, int]], bool],
                       gen_dir: Union[str, Path], max_tries=1) -> bool:
    lock_file = Path(gen_dir) / 'ports.lock'
    with FileLock(lock_file):
        for _ in range(max_tries):
            port_set = alloc_port_set(port_spec)
            if do_func(port_set):
                return True
    return False
