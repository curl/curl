#!/bin/sh
# Copyright (C) Viktor Szakats
#
# SPDX-License-Identifier: curl

set -eu

cd -- "$(dirname "${0}")"/../..

git ls-files -z | xargs -0 -r \
codespell \
  --skip '.github/scripts/pyspelling.words' \
  --skip '.github/scripts/typos.toml' \
  --skip 'docs/THANKS' \
  --skip 'projects/OS400/*' \
  --skip 'projects/vms/*' \
  --skip 'RELEASE-NOTES' \
  --skip 'scripts/wcurl' \
  --skip 'tests/unit/unit1625.c' \
  --skip 'tests/unit/unit1627.c' \
  --skip 'tests/perf/urlparser.c' \
  --skip 'tests/data/data*' \
  --skip 'tests/data/test4981' \
  --ignore-regex '.*spellchecker:disable-line' \
  --ignore-words '.github/scripts/codespell-ignore.words' \
  --
