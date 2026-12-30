#!/bin/sh
# Copyright (C) Viktor Szakats
#
# SPDX-License-Identifier: curl

set -eu

for f in ./test*; do
  o="$(xmllint --xpath '/testcase/client/command/text()' "${f}" 2>/dev/null | tr '\n' ' ' | sed -E -e 's/^ *//' -e 's/ +$//g')"
  [ -n "${o}" ] && printf '%s: %s\n' "${f}" "${o}"
done
