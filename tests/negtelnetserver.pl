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

# A telnet server which negotiates.

use strict;
use warnings;

use Errno qw(EINTR);
use File::Basename qw(dirname);
use IO::Select;
use IO::Socket::INET;
use Socket qw(SHUT_RDWR SOMAXCONN);

BEGIN {
    push(@INC, $ENV{'srcdir'}) if(defined $ENV{'srcdir'});
    push(@INC, dirname($0));
    push(@INC, ".");
}

use processhelp qw(
    our_getpid
    write_pidfile
);

use constant {
    STATE_NO_NEG    => 0,
    STATE_START_NEG => 1,
    STATE_WILL      => 2,
    STATE_WONT      => 3,
    STATE_DO        => 4,
    STATE_DONT      => 5,

    # Negotiation tokens
    TOK_SE   => 240, # End of sub-negotiation options
    TOK_SB   => 250, # Start of sub-negotiation options
    TOK_WILL => 251, # Confirm willingness to negotiate
    TOK_WONT => 252, # Confirm unwillingness to negotiate
    TOK_DO   => 253, # Indicate willingness to negotiate
    TOK_DONT => 254, # Indicate unwillingness to negotiate
    TOK_IAC  => 255, # Start of a negotiation sequence

    # Negotiation options
    OPT_BINARY            => 0,  # Binary Transmission
    OPT_SUPPRESS_GO_AHEAD => 3,  # Suppress Go Ahead
    OPT_NAWS              => 31, # NAWS - width and height of client
    OPT_NEW_ENVIRON       => 39, # NEW-ENVIRON - environment variables on client
    OPT_CHARSET           => 42, # Charset option
};

my %TOKEN_NAMES = (
    TOK_SE()   => 'SE',
    TOK_SB()   => 'SB',
    TOK_WILL() => 'WILL',
    TOK_WONT() => 'WONT',
    TOK_DO()   => 'DO',
    TOK_DONT() => 'DONT',
    TOK_IAC()  => 'IAC',
);

my %OPT_VALS = (
    BINARY            => OPT_BINARY,
    SUPPRESS_GO_AHEAD => OPT_SUPPRESS_GO_AHEAD,
    NAWS              => OPT_NAWS,
    NEW_ENVIRON       => OPT_NEW_ENVIRON,
    CHARSET           => OPT_CHARSET,
);

my %OPT_NAMES = reverse %OPT_VALS;

my $IDENT = 'NTEL';

# The string that indicates the test framework is checking our aliveness
my $VERIFIED_REQ = 'verifiedserver';

my $addr    = '127.0.0.1';
my $port    = 9019;
my $verbose = 0;
my $pidfile;
my $logfile;
my $srcdir;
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
    elsif($ARGV[0] eq '--addr') {
        if(defined $ARGV[1]) {
            $addr = $ARGV[1];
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

sub token_name {
    my ($val) = @_;
    return exists $TOKEN_NAMES{$val} ? $TOKEN_NAMES{$val} : '<unknown>';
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

sub send_iac {
    my ($sock, @bytes) = @_;
    return send_all($sock, pack('C*', TOK_IAC, @bytes));
}

sub send_do {
    my ($sock, $opt) = @_;
    logmsg('DEBUG', "Sending DO $opt");
    return send_iac($sock, TOK_DO, $OPT_VALS{$opt});
}

sub send_dont {
    my ($sock, $opt) = @_;
    logmsg('DEBUG', "Sending DONT $opt");
    return send_iac($sock, TOK_DONT, $OPT_VALS{$opt});
}

sub send_will {
    my ($sock, $opt) = @_;
    logmsg('DEBUG', "Sending WILL $opt");
    return send_iac($sock, TOK_WILL, $OPT_VALS{$opt});
}

sub send_wont {
    my ($sock, $opt) = @_;
    logmsg('DEBUG', "Sending WONT $opt");
    return send_iac($sock, TOK_WONT, $OPT_VALS{$opt});
}

sub neg_recv {
    my ($sock, $nbytes) = @_;
    my $state = STATE_NO_NEG;
    my $buffer = '';

    # If we keep receiving negotiation sequences, we do not fill the buffer.
    # Keep looping while we can, and until we have something to give back
    # to the caller.
    while(length($buffer) == 0) {
        my $chunk;
        my $nread = sysread($sock, $chunk, $nbytes);
        if(!defined $nread) {
            next if($! == EINTR);
            logmsg('ERROR', "sysread failed: $!");
            last;
        }
        last if($nread == 0);

        for my $byte (unpack('C*', $chunk)) {
            if($state == STATE_NO_NEG) {
                if($byte == TOK_IAC) {
                    logmsg('DEBUG', "Starting negotiation (IAC)");
                    $state = STATE_START_NEG;
                }
                else {
                    $buffer .= pack('C', $byte);
                }
            }
            elsif($state == STATE_START_NEG) {
                logmsg('DEBUG', "In negotiation (" . token_name($byte) . ")");
                if($byte == TOK_WILL) {
                    logmsg('DEBUG', "Client is willing");
                    $state = STATE_WILL;
                }
                elsif($byte == TOK_WONT) {
                    logmsg('DEBUG', "Client is unwilling");
                    $state = STATE_WONT;
                }
                elsif($byte == TOK_DO) {
                    logmsg('DEBUG', "Client can do");
                    $state = STATE_DO;
                }
                elsif($byte == TOK_DONT) {
                    logmsg('DEBUG', "Client cannot do");
                    $state = STATE_DONT;
                }
                else {
                    logmsg('ERROR', "Unexpected byte $byte in state $state");
                    $state = STATE_NO_NEG;
                }
            }
            elsif($state == STATE_WILL || $state == STATE_WONT ||
                  $state == STATE_DO   || $state == STATE_DONT) {
                if(exists $OPT_NAMES{$byte}) {
                    logmsg('DEBUG', "Option: $OPT_NAMES{$byte}");
                }
                else {
                    logmsg('ERROR', "Unexpected byte $byte in state $state");
                }
                $state = STATE_NO_NEG;
            }
            else {
                logmsg('ERROR', "Unexpected byte $byte in state $state");
                $state = STATE_NO_NEG;
            }
        }
    }

    return $buffer;
}

sub handle_client {
    my ($client) = @_;
    binmode($client);

    # Send some initial negotiations.
    send_do($client, 'NEW_ENVIRON') or return;
    send_will($client, 'NEW_ENVIRON') or return;
    send_dont($client, 'NAWS') or return;
    send_wont($client, 'NAWS') or return;

    # Get the data passed through the negotiator
    my $data = neg_recv($client, 4 * 1024);
    logmsg('DEBUG', "Incoming data: '$data'");

    my $response;
    if(index($data, $VERIFIED_REQ) != -1) {
        logmsg('DEBUG', "Received verification request from test framework");
        $response = "WE ROOLZ: " . our_getpid();
    }
    else {
        logmsg('DEBUG', "Received normal request - echoing back");
        $response = $data;
        $response =~ s/^\s+//;
        $response =~ s/\s+$//;
    }

    if(length($response) > 0) {
        logmsg('DEBUG', "Sending '$response'");
        send_all($client, $response);
    }

    # Put some effort into making a clean socket shutdown
    # that does not give the client ECONNRESET
    if(IO::Select->new($client)->can_read(0.1)) {
        my $discard;
        sysread($client, $discard, 4 * 1024);
    }
    $client->shutdown(SHUT_RDWR);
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
    LocalAddr => $addr,
    LocalPort => $port,
    Listen    => SOMAXCONN,
    ReuseAddr => 1,
);
if(!$server) {
    logmsg('ERROR', "Failed to bind $addr:$port: $!");
    exit(1);
}

logmsg('INFO', "Listening on $addr:$port");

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
