#!/usr/bin/env python3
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
import argparse
import asyncio
import logging
import re
from typing import Optional

import websockets

log = logging.getLogger(__name__)

KB = 1024
MB = KB ** 2
GB = KB ** 3

def parse_size(m: Optional[re.Match]):
    if m is None:
        return None
    size = int(m.group(1))
    if not m.group(2):
        pass
    sz_str = str(m.group(2)).lower()
    if sz_str == 'kb':
        size *= KB
    elif sz_str == 'mb':
        size *= MB
    elif sz_str == 'gb':
        size *= GB
    return size


async def handler(websocket: websockets.ServerConnection):
    peer = websocket.remote_address
    print(f"client from {peer[0]}:{peer[1]}", flush=True)
    print("handshake complete", flush=True)

    if websocket.request is None:
        log.error("cannot download when websocket request is None")
        raise ValueError("cannot download when websocket request is None")
    dl_size = parse_size(re.search(r'/(\d+)(mb|kb|gb)?',
                                   websocket.request.path,
                                   flags=re.IGNORECASE))
    print(f"start download of {dl_size} bytes ws data", flush=True)
    large_dl_size = 16 * KB
    if dl_size:
        if dl_size < large_dl_size:
            frame = b'x' * dl_size
        else:
            frame = b'x' * large_dl_size
        nframes = max(int(dl_size / len(frame)), 1)

        for _ in range(nframes):
            await websocket.send(frame)
            # print(f"sent frame {index}, len={len(frame)}", flush=True)

    print("response done", flush=True)


async def main():
    parser = argparse.ArgumentParser(prog='ws_4frames_server', description="""
        Run a websocket 4frames server.
        """)
    parser.add_argument("--port", type=int,
                        default=9876, help="port to listen on")
    args = parser.parse_args()

    logging.basicConfig(
        format="%(asctime)s %(message)s",
        level=logging.WARNING,
    )

    print(f"listening on ws://localhost:{args.port}", flush=True)
    async with websockets.serve(handler, 'localhost', args.port):
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
