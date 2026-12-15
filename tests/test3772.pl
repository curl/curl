#!/usr/bin/env perl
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
use strict;
use warnings;

# Keep curl's stdin open, with no data, until curl exits. A curl that honors
# --max-time while waiting for upload data exits 28 on its own; one that stays
# blocked in read() is killed when the alarm fires.

my ($curl, $destination) = @ARGV;
die "Usage: $0 curl destination\n" unless(defined $destination);

my $pid = open(my $stdin, "|-", $curl, "-q", "-sS", "--max-time", "0.2",
               "-T", "-", "file://$destination")
    or die "cannot run curl: $!\n";

local $SIG{ALRM} = sub { kill("KILL", $pid); };
alarm(5);
waitpid($pid, 0);
my $status = $?;
alarm(0);
close($stdin);

if($status & 127) {
    print STDERR "curl was still waiting for stdin after 5 seconds\n";
    exit 1;
}
exit($status >> 8);
