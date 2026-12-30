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
#***************************************************************************

# DICT server.

use strict;
use warnings;

use Errno qw(EINTR);
use File::Basename qw(dirname);
use IO::Socket::INET;
use Socket qw(SOMAXCONN);

BEGIN {
    push(@INC, $ENV{'srcdir'}) if(defined $ENV{'srcdir'});
    push(@INC, dirname($0));
    push(@INC, ".");
}

use processhelp qw(
    our_getpid
    write_pidfile
);

my $IDENT = 'DICT';

# The string that indicates the test framework is checking our aliveness
my $VERIFIED_REQ = 'verifiedserver';

my $host    = '127.0.0.1';
my $port    = 9016;
my $verbose = 0;
my $pidfile;
my $logfile;
my $srcdir;
my $logdir;
my $id;
my $wrote_pidfile = 0;
my $got_exit_signal = 0;

while(@ARGV) {
    if($ARGV[0] eq '--port') {
        if(defined $ARGV[1] && $ARGV[1] =~ /^(\d+)$/) {
            $port = $1;
            shift @ARGV;
        }
    }
    elsif($ARGV[0] eq '--host') {
        if(defined $ARGV[1]) {
            $host = $ARGV[1];
            shift @ARGV;
        }
    }
    elsif($ARGV[0] eq '--verbose') {
        if(defined $ARGV[1] && $ARGV[1] =~ /^(\d+)$/) {
            $verbose = $1;
            shift @ARGV;
        }
        else {
            $verbose = 1;
        }
    }
    elsif($ARGV[0] eq '--pidfile') {
        if(defined $ARGV[1]) {
            $pidfile = $ARGV[1];
            shift @ARGV;
        }
    }
    elsif($ARGV[0] eq '--logfile') {
        if(defined $ARGV[1]) {
            $logfile = $ARGV[1];
            shift @ARGV;
        }
    }
    elsif($ARGV[0] eq '--logdir') {
        if(defined $ARGV[1]) {
            $logdir = $ARGV[1];
            shift @ARGV;
        }
    }
    elsif($ARGV[0] eq '--srcdir') {
        if(defined $ARGV[1]) {
            $srcdir = $ARGV[1];
            shift @ARGV;
        }
    }
    elsif($ARGV[0] eq '--id') {
        if(defined $ARGV[1]) {
            $id = $ARGV[1];
            shift @ARGV;
        }
    }
    elsif($ARGV[0] eq '--ipv4') {
        # IPv4 is the default
    }
    else {
        die "Unknown option: $ARGV[0]\n";
    }
    shift @ARGV;
}

sub logmsg {
    my ($level, $msg) = @_;
    return if($level eq 'DEBUG' && !$verbose);

    my ($sec, $min, $hour, $mday, $mon, $year) = localtime();
    my $line = sprintf("%04d-%02d-%02d %02d:%02d:%02d %-5s [%s] %s\n",
                       $year + 1900, $mon + 1, $mday, $hour, $min, $sec,
                       $level, $IDENT, $msg);

    if($logfile) {
        if(open(my $fh, ">>", $logfile)) {
            print $fh $line;
            close($fh);
        }
    }
    if(!$logfile || $verbose) {
        print $line;
    }
}

sub send_all {
    my ($sock, $bytes) = @_;
    my $len = length($bytes);
    my $offset = 0;

    while($offset < $len) {
        my $written = syswrite($sock, $bytes, $len - $offset, $offset);
        if(!defined $written) {
            next if($! == EINTR);
            logmsg('ERROR', "syswrite failed: $!");
            return 0;
        }
        $offset += $written;
    }
    return 1;
}

sub handle_client {
    my ($client) = @_;
    binmode($client);

    # First, send a response to allow the client to continue.
    my $rsp = "220 dictserver <xnooptions> <msgid\@msgid>\n";
    send_all($client, $rsp) or return;

    # Receive the request.
    my $data = '';
    while(1) {
        my $nread = sysread($client, $data, 1024);
        if(!defined $nread) {
            next if($! == EINTR);
            logmsg('ERROR', "sysread failed: $!");
            return;
        }
        last;
    }
    if($logdir) {
        if(open(my $fh, ">>", "$logdir/server.input")) {
            binmode($fh);
            print $fh $data;
            close($fh);
        }
        else {
            logmsg('ERROR', "failed to open $logdir/server.input: $!");
        }
    }
    $data =~ s/^\s+//;
    $data =~ s/\s+$//;
    logmsg('DEBUG', "Incoming data: '$data'");

    my $response_data;
    if(index($data, $VERIFIED_REQ) != -1) {
        logmsg('DEBUG', "Received verification request from test framework");
        $response_data = "WE ROOLZ: " . our_getpid();
    }
    else {
        logmsg('DEBUG', "Received normal request");
        $response_data = "No matches";
    }

    # Send back a failure to find.
    my $response = "552 $response_data\n";
    logmsg('DEBUG', "Responding with '$response'");
    send_all($client, $response);
}

sub cleanup_pidfile {
    if($wrote_pidfile && $pidfile && -f $pidfile) {
        unlink($pidfile);
        $wrote_pidfile = 0;
    }
}

sub exit_signal_handler {
    $got_exit_signal = 1;
    cleanup_pidfile();
    exit(0);
}

END {
    cleanup_pidfile();
}

$SIG{PIPE} = 'IGNORE';
$SIG{INT}  = \&exit_signal_handler;
$SIG{TERM} = \&exit_signal_handler;

my $server = IO::Socket::INET->new(
    Proto     => 'tcp',
    LocalAddr => $host,
    LocalPort => $port,
    Listen    => SOMAXCONN,
    ReuseAddr => 1,
);
if(!$server) {
    logmsg('ERROR', "Failed to bind $host:$port: $!");
    exit(1);
}

logmsg('INFO', "Listening on $host:$port");

if($pidfile) {
    if(write_pidfile($pidfile)) {
        $wrote_pidfile = 1;
    }
    else {
        logmsg('ERROR', "Failed to write pidfile '$pidfile': $!");
        exit(1);
    }
}

while(!$got_exit_signal) {
    my $client = $server->accept();
    if(!$client) {
        next if($! == EINTR);
        last if($got_exit_signal);
        logmsg('ERROR', "accept failed: $!");
        next;
    }
    eval {
        handle_client($client);
    };
    if($@) {
        logmsg('ERROR', "Error during request: $@");
    }
    $client->close();
}

$server->close();
logmsg('INFO', "Returning 0");
exit(0);
