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

use POSIX qw(:sys_wait_h _exit);
use Time::HiRes qw(clock_gettime sleep CLOCK_MONOTONIC);

use constant WATCHDOG_SECONDS => 2.0;

sub fail {
    print STDERR "$_[0]\n";
    exit 1;
}

sub exitcode {
    my ($status) = @_;
    return 128 + ($status & 127) if($status & 127);
    return $status >> 8;
}

sub run_upload {
    my ($curl, $destination, $input) = @_;
    pipe(my $reader, my $writer) or fail("pipe failed: $!");

    my $pid = fork();
    fail("fork failed: $!") unless(defined $pid);
    if(!$pid) {
        close($writer);
        open(STDIN, "<&", $reader) or _exit(125);
        close($reader);
        exec {$curl} $curl, "-q", "-sS", "--max-time", "0.2",
            "-T", "-", "file://$destination" or _exit(125);
    }

    close($reader);
    my $writer_open = 1;
    if(defined $input) {
        my $written = syswrite($writer, $input);
        if(!defined($written) || ($written != length($input))) {
            kill("KILL", $pid);
            waitpid($pid, 0);
            close($writer);
            fail("failed writing test input");
        }
        close($writer);
        $writer_open = 0;
    }

    my $started = clock_gettime(CLOCK_MONOTONIC);
    my $status;
    while(1) {
        my $result = waitpid($pid, WNOHANG);
        if($result == $pid) {
            $status = $?;
            last;
        }
        fail("waitpid failed: $!") if($result < 0);
        if((clock_gettime(CLOCK_MONOTONIC) - $started) >=
           WATCHDOG_SECONDS) {
            kill("KILL", $pid);
            waitpid($pid, 0);
            close($writer) if($writer_open);
            fail("stalled stdin still running after 2.0 seconds");
        }
        sleep(0.01);
    }
    close($writer) if($writer_open);

    return (exitcode($status),
            clock_gettime(CLOCK_MONOTONIC) - $started);
}

sub read_file {
    my ($filename) = @_;
    open(my $fh, "<", $filename) or fail("cannot read $filename: $!");
    binmode($fh);
    local $/;
    my $contents = <$fh>;
    close($fh) or fail("cannot close $filename: $!");
    return defined($contents) ? $contents : "";
}

my ($curl, $base) = @ARGV;
fail("Usage: $0 curl output-base") unless(defined $base && @ARGV == 2);

my $payload = "known upload\n";
my $ready = "$base.ready";
my $stalled = "$base.stalled";
unlink($ready, $stalled);

my ($ready_code) = run_upload($curl, $ready, $payload);
fail("ready stdin exited $ready_code") if($ready_code);
fail("ready stdin changed upload data") if(read_file($ready) ne $payload);

my ($stalled_code, $elapsed) = run_upload($curl, $stalled, undef);
fail("stalled stdin exited $stalled_code instead of 28")
    if($stalled_code != 28);
fail("stalled stdin timed out too early: $elapsed seconds")
    if($elapsed < 0.10);
fail("stalled stdin timed out too late: $elapsed seconds")
    if($elapsed > WATCHDOG_SECONDS);

print "OK\n";
