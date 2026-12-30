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

package getpart;

use strict;
use warnings;

BEGIN {
    use base qw(Exporter);

    our @EXPORT = qw(
        compareparts
        fulltest
        checktest
        checkxml
        getpart
        getpartattr
        loadarray
        loadtest
        partexists
        striparray
        writearray
    );
}

use Memoize qw(memoize flush_cache);

my @xml;      # test data file contents
my $xmlfile;  # test data filename

my $warning = 0;
my $trace = 0;

# Normalize the part function arguments for proper caching. This includes the
# filename in the arguments since that is an implied parameter that affects the
# return value.  Any error messages are only displayed the first time, but
# those are disabled by default anyway, so should never been seen outside
# development.
sub normalize_part {
    push @_, $xmlfile;
    return join("\t", @_);
}

sub testcaseattr {
    my %hash;
    for(@xml) {
        if(($_ =~ /^ *\<testcase ([^>]*)/)) {
            my $attr = $1;
            while($attr =~ s/ *([^=]*)= *(\"([^\"]*)\"|\'([^\']*)\')//) {
                my ($var, $cont) = ($1, $2);
                $cont =~ s/^\"(.*)\"$/$1/;
                $cont =~ s/^\'(.*)\'$/$1/;
                $hash{$var} = $cont;
            }
        }
    }
    return %hash;
}

sub getpartattr {
    # if $part is undefined (ie only one argument) then
    # return the attributes of the section

    my ($section, $part) = @_;

    my %hash;
    my $inside = 0;

  # print "Section: $section, part: $part\n";

    for(@xml) {
      # print "$inside: $_";
        if(!$inside && ($_ =~ /^ *\<$section/)) {
            $inside++;
        }
        if((1 == $inside) && (($_ =~ /^ *\<$part ([^>]*)/) ||
                              !(defined($part)))
             ) {
            $inside++;
            my $attr = $1;

            while($attr =~ s/ *([^=]*)= *(\"([^\"]*)\"|\'([^\']*)\')//) {
                my ($var, $cont) = ($1, $2);
                $cont =~ s/^\"(.*)\"$/$1/;
                $cont =~ s/^\'(.*)\'$/$1/;
                $hash{$var} = $cont;
            }
            last;
        }
        # detect end of section when part was not found
        elsif((1 == $inside) && ($_ =~ /^ *\<\/$section\>/)) {
            last;
        }
        elsif((2 == $inside) && ($_ =~ /^ *\<\/$part/)) {
            $inside--;
        }
    }
    return %hash;
}
memoize('getpartattr', NORMALIZER => 'normalize_part');  # cache each result

sub getpart {
    my ($section, $part) = @_;

    my @this;
    my $inside = 0;
    my $line;

    for(@xml) {
        $line++;
        if(!$inside && ($_ =~ /^ *\<$section/)) {
            $inside++;
        }
        elsif(($inside >= 1) && ($_ =~ /^ *\<$part[ \>]/)) {
            if($inside > 1) {
                push @this, $_;
            }
            $inside++;
        }
        elsif(($inside >= 2) && ($_ =~ /^ *\<\/$part[ \>]/)) {
            if($inside > 2) {
                push @this, $_;
            }
            $inside--;
        }
        elsif(($inside >= 1) && ($_ =~ /^ *\<\/$section/)) {
            if($inside > 1) {
                print STDERR "$xmlfile:$line:1: error: missing </$part> tag before </$section>\n";
                @this = ("format error in $xmlfile");
            }
            if($trace && @this) {
                print STDERR "*** getpart.pm: $section/$part returned data!\n";
            }
            if($warning && !@this) {
                print STDERR "*** getpart.pm: $section/$part returned empty!\n";
            }
            return @this;
        }
        elsif($inside >= 2) {
            push @this, $_;
        }
    }
    if($trace && @this) {
        # section/part has data but end of section not detected,
        # end of file implies end of section.
        print STDERR "*** getpart.pm: $section/$part returned data!\n";
    }
    if($warning && !@this) {
        # section/part does not exist or has no data without an end of
        # section; end of file implies end of section.
        print STDERR "*** getpart.pm: $section/$part returned empty!\n";
    }
    return @this;
}
memoize('getpart', NORMALIZER => 'normalize_part');  # cache each result

sub partexists {
    my ($section, $part) = @_;

    my $inside = 0;

    for(@xml) {
        if(!$inside && ($_ =~ /^ *\<$section/)) {
            $inside++;
        }
        elsif((1 == $inside) && ($_ =~ /^ *\<$part[ \>]/)) {
            return 1; # exists
        }
        elsif((1 == $inside) && ($_ =~ /^ *\<\/$section/)) {
            return 0; # does not exist
        }
    }
    return 0; # does not exist
}

# The code currently never calls this more than once per part per file, so
# caching a result that is never used again only slows things down.
# memoize('partexists', NORMALIZER => 'normalize_part');  # cache each result

sub loadtest {
    my ($file, $original, $force) = @_;

    if(!$force && defined $xmlfile && $file eq $xmlfile) {
        # This test is already loaded
        return
    }

    undef @xml;
    $xmlfile = "";

    # flush results cached from an earlier load, the file may have been
    # regenerated since with new variable substitutions
    flush_cache('getpart');
    flush_cache('getpartattr');

    if(open(my $xmlh, "<", $file)) {
        if($original) {
            binmode $xmlh, ':crlf';
        }
        else {
            binmode $xmlh; # for crapage systems, use binary
        }
        while(<$xmlh>) {
            push @xml, $_;
        }
        close($xmlh);
        if(!@xml) {
            print STDERR "file $file is empty!\n";
            return 1;
        }
    }
    else {
        # failure
        if($warning) {
            print STDERR "file $file would not open!\n";
        }
        return 1;
    }
    $xmlfile = $file;
    return 0;
}

# Return entire document as list of lines
sub fulltest {
    return @xml;
}

sub eol_detect {
    my ($content) = @_;

    my $cr = () = $content =~ /\r/g;
    my $lf = () = $content =~ /\n/g;

    if($cr > 0 && $lf == 0) {
        return "cr";
    }
    elsif($cr == 0 && $lf > 0) {
        return "lf";
    }
    elsif($cr == 0 && $lf == 0) {
        return "bin";
    }
    elsif($cr == $lf) {
        return "crlf";
    }

    return "";
}

# Validate XML well-formedness with respect to '<' and '>' (tags, attributes,
# comments, CDATA, processing instructions, and ']]>' in character data).
# Returns an error message string if invalid, or "" if valid.
sub checkxml {
    my ($file, $content) = @_;

    if(!defined $content) {
        $content = join("", @xml);
    }

    my @stack;
    my $line = 1;
    my $root_seen = 0;
    my $pos = 0;
    my $len = length($content);

    while($pos < $len) {
        my $lt = index($content, '<', $pos);
        my $text;
        if($lt < 0) {
            $text = substr($content, $pos);
            $pos = $len;
        }
        else {
            $text = substr($content, $pos, $lt - $pos);
            $pos = $lt;
        }

        if(length($text)) {
            if(!@stack) {
                if($text =~ /[^\s]/) {
                    my $pre = substr($text, 0, $-[0]);
                    my $errline = $line + ($pre =~ tr/\n//);
                    return "$file:$errline: invalid XML: unexpected content outside root element";
                }
            }
            elsif($text =~ /\]\]>/) {
                my $pre = substr($text, 0, $-[0]);
                my $errline = $line + ($pre =~ tr/\n//);
                return "$file:$errline: invalid XML: ']]>' is not allowed in character data (use %GT instead of '>')";
            }
            $line += ($text =~ tr/\n//);
        }

        last if($lt < 0);

        pos($content) = $pos;

        # Processing instruction / XML declaration: <?target ... ?>
        if($content =~ /\G<\?([A-Za-z_:][A-Za-z0-9_.:-]*)(?=\s|\?>)/gc) {
            my $target = $1;
            if($pos > 0 && lc($target) eq 'xml') {
                return "$file:$line: invalid XML: XML declaration '<?$target' is only allowed at the start of the file (use %LT and %GT for literal '<' and '>')";
            }
            my $end = index($content, '?>', pos($content));
            if($end < 0) {
                return "$file:$line: invalid XML: unclosed processing instruction '<?$target' (use %LT instead of '<')";
            }
            my $body = substr($content, pos($content), $end - pos($content));
            $line += ($body =~ tr/\n//);
            $pos = $end + 2;
            next;
        }
        if($content =~ /\G<\?/gc) {
            return "$file:$line: invalid XML: malformed processing instruction starting with '<?' (use %LT instead of '<')";
        }

        # XML comment: <!-- ... -->
        if($content =~ /\G<!--/gc) {
            my $end = index($content, '-->', pos($content));
            if($end < 0) {
                return "$file:$line: invalid XML: unclosed XML comment '<!--' (use %LT instead of '<')";
            }
            my $body = substr($content, pos($content), $end - pos($content));
            if($body =~ /--/ || $body =~ /-$/) {
                return "$file:$line: invalid XML: '--' is not allowed inside XML comment";
            }
            $line += ($body =~ tr/\n//);
            $pos = $end + 3;
            next;
        }

        # CDATA section: <![CDATA[ ... ]]>
        if($content =~ /\G<!\[CDATA\[/gc) {
            if(!@stack) {
                return "$file:$line: invalid XML: CDATA section outside root element";
            }
            my $end = index($content, ']]>', pos($content));
            if($end < 0) {
                return "$file:$line: invalid XML: unclosed CDATA section '<![CDATA[' (use %LT instead of '<')";
            }
            my $body = substr($content, pos($content), $end - pos($content));
            $line += ($body =~ tr/\n//);
            $pos = $end + 3;
            next;
        }

        # Closing tag: </name>
        if($content =~ /\G<\/([A-Za-z_:][A-Za-z0-9_.:-]*)\s*>/sgc) {
            my $tag = $1;
            my $match = substr($content, $pos, pos($content) - $pos);
            if(!@stack) {
                return "$file:$line: invalid XML: unexpected closing tag '</$tag>' (use %LT and %GT for literal '<' and '>')";
            }
            my $top = pop @stack;
            if($top->[0] ne $tag) {
                return "$file:$line: invalid XML: unexpected closing tag '</$tag>' inside '<$top->[0]>' (opened on line $top->[1]); use %LT and %GT for literal '<' and '>'";
            }
            $line += ($match =~ tr/\n//);
            $pos = pos($content);
            next;
        }
        if($content =~ /\G<\//gc) {
            my $snippet = substr($content, $pos, 40);
            $snippet =~ s/[\r\n].*//s;
            return "$file:$line: invalid XML: malformed closing tag near '$snippet' (use %LT and %GT for literal '<' and '>')";
        }

        # Opening or empty-element tag: <name attr="val" ... /?>
        if($content =~ /\G<([A-Za-z_:][A-Za-z0-9_.:-]*)(?:\s+[A-Za-z_:][A-Za-z0-9_.:-]*\s*=\s*(?:"[^<"]*"|'[^<']*'))*\s*(\/?)>/sgc) {
            my ($tag, $empty) = ($1, $2);
            my $match = substr($content, $pos, pos($content) - $pos);
            if(!@stack) {
                if($root_seen) {
                    return "$file:$line: invalid XML: unexpected tag '<$tag>' after root element";
                }
                $root_seen = 1;
            }
            if(!$empty) {
                push @stack, [$tag, $line];
            }
            $line += ($match =~ tr/\n//);
            $pos = pos($content);
            next;
        }

        # Any other '<' is invalid XML
        my $snippet = substr($content, $pos, 40);
        $snippet =~ s/[\r\n].*//s;
        return "$file:$line: invalid XML: invalid '<' or tag syntax near '$snippet' (use %LT and %GT for literal '<' and '>')";
    }

    if(@stack) {
        my $top = $stack[-1];
        return "$file:$top->[1]: invalid XML: unclosed tag '<$top->[0]>' (use %LT and %GT for literal '<' and '>')";
    }

    if(!$root_seen) {
        return "$file:1: invalid XML: missing root element";
    }

    return "";
}

sub checktest {
    my ($file) = @_;

    if(open(my $xmlh, '<', $file)) {
        binmode $xmlh; # we want the raw data to check original newlines
        my $content = do { local $/; <$xmlh> };
        close($xmlh);

        if(index($content, '<?xml version="1.0" encoding="US-ASCII"?>') != 0) {
            print STDERR "*** getpart.pm: $file is missing the XML prolog.\n";
            return 1;
        }

        my $eol = eol_detect($content);
        if($eol eq '') {
            print STDERR "*** getpart.pm: $file has mixed newlines. Replace significant carriage return with %CR macro, or convert to consistent newlines.\n";
            return 1;
        }

        my $xmlerr = checkxml($file, $content);
        if($xmlerr) {
            print STDERR "*** getpart.pm: $xmlerr\n";
            return 1;
        }
    }

    return 0;
}

# write the test to the given file
sub savetest {
    my ($file) = @_;

    if(open(my $xmlh, ">", $file)) {
        binmode $xmlh; # for crapage systems, use binary
        for(@xml) {
            print $xmlh $_;
        }
        close($xmlh);
    }
    else {
        # failure
        if($warning) {
            print STDERR "file $file would not open!\n";
        }
        return 1;
    }
    return 0;
}

#
# Strip off all lines that match the specified pattern and return
# the new array.
#
sub striparray {
    my ($pattern, $arrayref) = @_;

    my @array;

    for(@$arrayref) {
        if($_ !~ /$pattern/) {
            push @array, $_;
        }
    }
    return @array;
}

#
# pass array *REFERENCES* !
#
sub compareparts {
    my ($firstref, $secondref) = @_;

    # we cannot compare arrays index per index since with data chunks,
    # they may not be "evenly" distributed
    my $first = join("", @$firstref);
    my $second = join("", @$secondref);

    if($first =~ /%alternatives\[/) {
        die "bad use of compareparts\n";
    }

    if($second =~ /%alternatives\[([^,]*),([^\]]*)\]/) {
        # there can be many %alternatives in this chunk, so we call
        # this function recursively
        my $alt = $second;
        $alt =~ s/%alternatives\[([^,]*),([^\]]*)\]/$1/;

        # check first alternative
        {
            my @f;
            my @s;
            push @f, $first;
            push @s, $alt;
            if(!compareparts(\@f, \@s)) {
                return 0;
            }
        }

        $alt = $second;
        $alt =~ s/%alternatives\[([^,]*),([^\]]*)\]/$2/;
        # check second alternative
        {
            my @f;
            my @s;
            push @f, $first;
            push @s, $alt;
            if(!compareparts(\@f, \@s)) {
                return 0;
            }
        }

        # neither matched
        return 1;
    }

    if($first ne $second) {
        return 1;
    }

    return 0;
}

#
# Write a given array to the specified file
#
sub writearray {
    my ($filename, $arrayref) = @_;

    open(my $temp, ">", $filename) or die "Failure writing file";
    binmode($temp, ":raw");  # Cygwin fix
    for(@$arrayref) {
        print $temp $_;
    }
    close($temp) or die "Failure writing file";
}

#
# Load a specified file and return it as an array
#
sub loadarray {
    my ($filename) = @_;
    my @array;

    if(open(my $temp, "<", $filename)) {
        while(<$temp>) {
            push @array, $_;
        }
        close($temp);
    }
    return @array;
}

1;
