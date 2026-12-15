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

# scripts used in test cases
TESTSCRIPTS = \
  test307.pl  \
  test610.pl  \
  test613.pl  \
  test745.pl  \
  test971.pl  \
  test1013.pl \
  test1022.pl \
  test1119.pl \
  test1135.pl \
  test1139.pl \
  test1140.pl \
  test1165.pl \
  test1167.pl \
  test1173.pl \
  test1175.pl \
  test1177.pl \
  test1222.pl \
  test1275.pl \
  test1276.pl \
  test1477.pl \
  test1486.pl \
  test1488.pl \
  test1544.pl \
  test1707.pl \
  test1792.pl \
  test3500.pl \
  test3772.pl \
  test3990.pl

SCHANNEL_MOCKUP = \
  schannel-mockup/CMakeLists.txt \
  schannel-mockup/Makefile.am \
  schannel-mockup/README.md \
  schannel-mockup/autogen.sh \
  schannel-mockup/configure.ac \
  schannel-mockup/include/.checksrc \
  schannel-mockup/include/bcrypt.h \
  schannel-mockup/include/curl_win32.h \
  schannel-mockup/include/ntsecapi.h \
  schannel-mockup/include/schannel.h \
  schannel-mockup/include/security.h \
  schannel-mockup/include/sspi.h \
  schannel-mockup/include/subauth.h \
  schannel-mockup/include/wincrypt.h \
  schannel-mockup/include/windows.h \
  schannel-mockup/schannel-mockup.pc.in \
  schannel-mockup/src/.checksrc \
  schannel-mockup/src/mock_compat.c \
  schannel-mockup/src/mock_crypto.c \
  schannel-mockup/src/mock_hash.c \
  schannel-mockup/src/mock_internal.h \
  schannel-mockup/src/mock_sspi.c \
  schannel-mockup/src/mock_win32.c \
  schannel-mockup/src/mock_x509.c \
  schannel-mockup/tests/.checksrc \
  schannel-mockup/tests/CMakeLists.txt \
  schannel-mockup/tests/Makefile.am \
  schannel-mockup/tests/test_credentials.c \
  schannel-mockup/tests/test_crypto_store.c \
  schannel-mockup/tests/test_encrypt_decrypt.c \
  schannel-mockup/tests/test_sspi_handshake.c

EXTRA_DIST =         \
  CMakeLists.txt     \
  allversions.pm     \
  appveyor.pm        \
  azure.pm           \
  devtest.pl         \
  dictserver.py      \
  directories.pm     \
  ech_combos.py      \
  ech_tests.sh       \
  ftpserver.pl       \
  getpart.pm         \
  globalconfig.pm    \
  http-server.pl     \
  http2-server.pl    \
  http3-server.pl    \
  memanalyze.pl      \
  memanalyzer.pm     \
  negtelnetserver.py \
  nghttpx.conf       \
  pathhelp.pm        \
  processhelp.pm     \
  rtspserver.pl      \
  runner.pm          \
  runtests.pl        \
  secureserver.pl    \
  serverhelp.pm      \
  servers.pm         \
  sshhelp.pm         \
  sshserver.pl       \
  test-linter.pl     \
  testcurl.pl        \
  testutil.pm        \
  tftpserver.pl      \
  util.py            \
  valgrind.pm        \
  valgrind.supp      \
  $(TESTSCRIPTS)     \
  $(SCHANNEL_MOCKUP)

# we have two variables here to make sure DIST_SUBDIRS does not get 'unit'
# added twice as then targets such as 'distclean' misbehave and try to
# do things twice in that subdir at times (and thus fails).
if BUILD_UNITTESTS
BUILD_UNIT = unit tunit
DIST_UNIT =
else
BUILD_UNIT =
DIST_UNIT = unit tunit
endif

SUBDIRS = certs data perf server libtest http $(BUILD_UNIT)
DIST_SUBDIRS = $(SUBDIRS) $(DIST_UNIT)

PERLFLAGS = -I$(srcdir)

CLEANFILES = .http.pid .https.pid .ftp.pid .ftps.pid

curl:
	@cd $(top_builddir) && $(MAKE)

TEST_COMMON =

if CROSSCOMPILING
TEST = @echo "NOTICE: we cannot run the tests when cross-compiling!"
PYTEST = $(TEST)
else # if not cross-compiling:

if BUILD_DOCS
else
TEST_COMMON += !documentation
endif

TEST = srcdir=$(srcdir) @PERL@ $(PERLFLAGS) $(srcdir)/runtests.pl $(TEST_COMMON)
TEST_A = -a
TEST_Q = -a -s
TEST_AM = -a -am
TEST_F = -a -p -r
TEST_T = -a -t -j20
TEST_E = -a -e

# ~<keyword> means that it runs all tests matching the keyword, but ignores
# their results (since these ones are likely to fail for no good reason)
TEST_NF = -a -p ~flaky ~timing-dependent

# special target for CI use
TEST_CI = $(TEST_NF) -r --retry=5 -j20 --buildinfo

PYTEST = pytest
endif

# make sure that PERL is pointing to an executable
perlcheck:
	@if ! test -x "@PERL@"; then echo 'No perl!'; exit 2; fi

build-certs: perlcheck
	(cd certs && $(MAKE))

# alias for 'test' to match CMake, where 'test' is a reserved target
tests: perlcheck all
	$(TEST) $(TEST_A) $(TFLAGS)

test: perlcheck all
	$(TEST) $(TFLAGS)

quiet-test: perlcheck all
	$(TEST) $(TEST_Q) $(TFLAGS)

am-test: perlcheck all
	$(TEST) $(TEST_AM) $(TFLAGS)

ci-test: perlcheck all
	$(TEST) $(TEST_CI) $(TFLAGS)

full-test: perlcheck all
	$(TEST) $(TEST_F) $(TFLAGS)

nonflaky-test: perlcheck all
	$(TEST) $(TEST_NF) $(TFLAGS)

torture-test: perlcheck all
	$(TEST) $(TEST_T) $(TFLAGS)

event-test: perlcheck all
	$(TEST) $(TEST_E) $(TFLAGS)

default-pytest: ci-pytest

ci-pytest: all
	srcdir=$(srcdir) $(PYTEST) -n auto -v $(srcdir)/http

checksrc:
	(cd libtest && $(MAKE) checksrc)
	(cd perf && $(MAKE) checksrc)
	(cd server && $(MAKE) checksrc)
	(cd tunit && $(MAKE) checksrc)
	(cd unit && $(MAKE) checksrc)

all-local: build-certs

distclean:
	rm -f $(CLEANFILES)
