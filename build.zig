//***************************************************************************
//                                  _   _ ____  _
//  Project                     ___| | | |  _ \| |
//                             / __| | | | |_) | |
//                            | (__| |_| |  _ <| |___
//                             \___|\___/|_| \_\_____|
//
// Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
//
// This software is licensed as described in the file COPYING, which
// you should have received as part of this distribution. The terms
// are also available at https://curl.se/docs/copyright.html.
//
// You may opt to use, copy, modify, merge, publish, distribute and/or sell
// copies of the Software, and permit persons to whom the Software is
// furnished to do so, under the terms of the COPYING file.
//
// This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF ANY
// KIND, either express or implied.
//
// SPDX-License-Identifier: curl
//
//***************************************************************************
// Zig build wrapper for curl's autotools/make build system.
// - Uses Zig as the build chain entry point.
// - Caches/reuses configured out-of-source build
//     (skips configure if Makefile exists).
// - Uses all Makefiles by driving top-level recursive make targets
//     (which delegate lib/src/tests/docs/scripts/etc. Makefiles).
// - Does NOT ignore tests by default: default step builds and runs tests.
//     Use -Dskip-tests=true to skip tests in the default step.
//
// Zig commands:
// - `zig build`                  build + run tests (default)
// - `zig build -Dskip-tests=true` build only (skip default tests)
// - `zig build build-all`        build all (make all)
// - `zig build configure`        autoreconf/configure only (cached)
// - `zig build run`              run built curl (.zig-cache/curl-build/src/curl), default: --version
// - `zig build run -Drun-arg=...` pass arg(s) to curl (repeatable)
// - `zig build test`             run test suite (make test)
// - `zig build test-quiet`       run tests (quiet)
// - `zig build test-full`        run full tests
// - `zig build test-nonflaky`    run nonflaky tests
// - `zig build test-torture`     run torture tests
// - `zig build test-event`       run event tests
// - `zig build test-am`          run automake tests
// - `zig build test-ci`          run CI tests
// - `zig build pytest`           run pytest
// - `zig build pytest-ci`        run CI pytest
// - `zig build check`            full check (test + examples + check-docs)
// - `zig build examples`         build/check examples
// - `zig build check-docs`       check docs
// - `zig build install-curl`     install (make install)
// - `zig build clean`            clean cached build dir
//
const std = @import("std");
pub fn build(b: *std.Build) void {
    const jobs = b.option([]const u8, "jobs", "Parallel jobs for make (default: nproc/4)") orelse "";
    const configure_args = b.option([]const []const u8, "configure-arg", "Extra argument passed to ./configure (repeatable)") orelse &.{};
    const prefix_opt = b.option([]const u8, "prefix", "Install prefix for configure (default: <repo>/zig-out)") orelse "zig-out";
    const skip_tests = b.option(bool, "skip-tests", "Skip running tests in the default step (default: false)") orelse false;

    // Out-of-source build directory under .zig-cache for reuse/caching across invocations.
    const build_dir = ".zig-cache/curl-build"; // the builded binary is in ./.zig-cache/curl-build/src/curl

    // Ensure build dir exists
    const mkdir_build = b.addSystemCommand(&.{ "sh", "-c", "mkdir -p .zig-cache/curl-build" });

    // autoreconf if configure script is missing (git checkout)
    const autoreconf = b.addSystemCommand(&.{
        "sh",
        "-c",
        "set -e; " ++
            "if [ ! -x ./configure ]; then " ++
            "  echo '[zig] configure missing, running autoreconf -fi'; " ++
            "  autoreconf -fi; " ++
            "else " ++
            "  echo '[zig] configure present, skipping autoreconf'; " ++
            "fi",
    });
    autoreconf.step.dependOn(&mkdir_build.step);

    // configure (out-of-source) - cached by presence of Makefile
    const configure = b.addSystemCommand(&.{ "sh", "-c" });
    configure.addArg(buildConfigureShell(b, build_dir, prefix_opt, configure_args));
    configure.step.dependOn(&autoreconf.step);

    // make targets (top-level Makefile drives all sub-makefiles)
    const make_all = addMake(b, build_dir, jobs, "all", &configure.step);

    // Test targets (top-level make targets from Makefile.am)
    const make_test = addMake(b, build_dir, jobs, "test", &make_all.step);
    const make_test_quiet = addMake(b, build_dir, jobs, "test-quiet", &make_all.step);
    const make_test_full = addMake(b, build_dir, jobs, "test-full", &make_all.step);
    const make_test_nonflaky = addMake(b, build_dir, jobs, "test-nonflaky", &make_all.step);
    const make_test_torture = addMake(b, build_dir, jobs, "test-torture", &make_all.step);
    const make_test_event = addMake(b, build_dir, jobs, "test-event", &make_all.step);
    const make_test_am = addMake(b, build_dir, jobs, "test-am", &make_all.step);
    const make_test_ci = addMake(b, build_dir, jobs, "test-ci", &make_all.step);
    const make_pytest = addMake(b, build_dir, jobs, "pytest", &make_all.step);
    const make_pytest_ci = addMake(b, build_dir, jobs, "pytest-ci", &make_all.step);

    const make_examples = addMake(b, build_dir, jobs, "examples", &make_all.step);
    const make_check_docs = addMake(b, build_dir, jobs, "check-docs", &make_all.step);
    const make_check = addMake(b, build_dir, jobs, "check", &make_all.step);
    const make_install = addMake(b, build_dir, jobs, "install", &make_all.step);
    const make_clean = addMake(b, build_dir, jobs, "clean", &configure.step);

    // Run the built curl binary from the out-of-source build tree.
    // Binary location (after build): .zig-cache/curl-build/src/curl
    //  (real libtool binary is usually at .zig-cache/curl-build/src/.libs/curl)
    // Run the built curl binary. Pass args with: zig build run `-Drun-arg=--version`
    //  (repeat `-Drun-arg for multiple args`). For complex quoting, run the binary directly.
    // Default (no -Drun-arg): runs `curl --version` so the step succeeds and shows the built binary.
    const run_args = b.option([]const []const u8, "run-arg", "Argument to pass to the curl binary for `zig build run` (repeatable; default: --version)") orelse &.{};
    const run_cmd = b.addSystemCommand(&.{
        "sh",
        "-c",
        "set -e; ROOT=\"$(pwd)\"; BDIR=\"$ROOT/.zig-cache/curl-build\"; BIN=\"$BDIR/src/curl\"; " ++
            "if [ ! -x \"$BIN\" ]; then echo \"[zig] curl binary not found at $BIN (build first)\"; exit 1; fi; " ++
            "echo \"[zig] running $BIN $*\"; " ++
            "exec \"$BIN\" \"$@\"",
        "zig-run-curl",
    });
    if (run_args.len > 0) {
        run_cmd.addArgs(run_args);
    } else {
        run_cmd.addArg("--version");
    }
    run_cmd.step.dependOn(&make_all.step);

    // Exposed steps
    b.step("configure", "autoreconf (if needed) + configure into .zig-cache/curl-build").dependOn(&configure.step);
    b.step("build-all", "make all (build libcurl, curl, docs/scripts via recursive makefiles)").dependOn(&make_all.step);
    b.step("run", "Run built curl binary (.zig-cache/curl-build/src/curl). Default: --version. Use -Drun-arg=... to pass args").dependOn(&run_cmd.step);

    b.step("test", "make test (run test suite; NOT ignored by default)").dependOn(&make_test.step);
    b.step("test-quiet", "make test-quiet").dependOn(&make_test_quiet.step);
    b.step("test-full", "make test-full").dependOn(&make_test_full.step);
    b.step("test-nonflaky", "make test-nonflaky").dependOn(&make_test_nonflaky.step);
    b.step("test-torture", "make test-torture").dependOn(&make_test_torture.step);
    b.step("test-event", "make test-event").dependOn(&make_test_event.step);
    b.step("test-am", "make test-am").dependOn(&make_test_am.step);
    b.step("test-ci", "make test-ci").dependOn(&make_test_ci.step);
    b.step("pytest", "make pytest").dependOn(&make_pytest.step);
    b.step("pytest-ci", "make pytest-ci").dependOn(&make_pytest_ci.step);

    b.step("examples", "make examples (build/check examples)").dependOn(&make_examples.step);
    b.step("check-docs", "make check-docs").dependOn(&make_check_docs.step);
    b.step("check", "make check (test + examples + check-docs)").dependOn(&make_check.step);
    b.step("install-curl", "make install into prefix").dependOn(&make_install.step);
    b.step("clean", "make clean in cached build dir").dependOn(&make_clean.step);

    // Default: build + test (build without test use `-Dskip-tests=true)
    b.default_step.dependOn(&make_all.step);
    if (!skip_tests) {
        b.default_step.dependOn(&make_test.step);
    }
}

fn addMake(
    b: *std.Build,
    build_dir: []const u8,
    jobs: []const u8,
    target: []const u8,
    dep: *std.Build.Step,
) *std.Build.Step.Run {
    const cmd = b.addSystemCommand(&.{ "sh", "-c" });
    cmd.addArg(buildMakeShell(b, build_dir, jobs, target));
    cmd.step.dependOn(dep);
    cmd.setName(b.fmt("make {s}", .{target}));
    return cmd;
}

fn buildConfigureShell(
    b: *std.Build,
    build_dir: []const u8,
    prefix: []const u8,
    extra_args: []const []const u8,
) []const u8 {
    const a = b.allocator;
    var cmd: std.ArrayList(u8) = .empty;
    defer cmd.deinit(a);

    append(a, &cmd, "set -e; ");
    append(a, &cmd, "ROOT=\"$(pwd)\"; ");
    appendf(a, &cmd, "BDIR=\"$ROOT/{s}\"; ", .{build_dir});
    appendf(a, &cmd, "PREFIX=\"{s}\"; ", .{prefix});
    append(a, &cmd, "case \"$PREFIX\" in /*) ;; *) PREFIX=\"$ROOT/$PREFIX\" ;; esac; ");
    append(a, &cmd, "if [ -f \"$BDIR/Makefile\" ]; then ");
    append(a, &cmd, "  echo \"[zig] configured build exists at $BDIR, skipping configure (rm -rf $BDIR to reconfigure)\"; ");
    append(a, &cmd, "else ");
    append(a, &cmd, "  echo \"[zig] configuring in $BDIR\"; mkdir -p \"$BDIR\"; cd \"$BDIR\"; ");
    // Auto-select a TLS backend when none was explicitly requested.
    // This avoids configure failure on systems where curl requires an explicit choice.
    append(a, &cmd, "TLS_OPT=\"\"; HAS_TLS_ARG=0; ");
    append(a, &cmd, "case \" ");
    for (extra_args) |arg| {
        append(a, &cmd, " ");
        for (arg) |c| {
            if (c == '"' or c == '\\' or c == '$' or c == '`') {
                cmd.append(a, '_') catch @panic("oom");
            } else {
                cmd.append(a, c) catch @panic("oom");
            }
        }
    }
    append(a, &cmd, " \" in *\" --with-ssl\"*|*\" --with-openssl\"*|*\" --with-gnutls\"*|*\" --with-mbedtls\"*|*\" --with-wolfssl\"*|*\" --with-rustls\"*|*\" --with-amissl\"*|*\" --with-schannel\"*|*\" --with-bearssl\"*|*\" --with-sectransp\"*|*\" --without-ssl\"*) HAS_TLS_ARG=1 ;; esac; ");
    append(a, &cmd, "if [ \"$HAS_TLS_ARG\" -eq 0 ]; then ");
    append(a, &cmd, "  if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists openssl; then TLS_OPT='--with-openssl'; ");
    append(a, &cmd, "  elif command -v pkg-config >/dev/null 2>&1 && pkg-config --exists gnutls; then TLS_OPT='--with-gnutls'; ");
    append(a, &cmd, "  elif command -v pkg-config >/dev/null 2>&1 && pkg-config --exists wolfssl; then TLS_OPT='--with-wolfssl'; ");
    append(a, &cmd, "  elif command -v pkg-config >/dev/null 2>&1 && pkg-config --exists mbedtls; then TLS_OPT='--with-mbedtls'; ");
    append(a, &cmd, "  else TLS_OPT='--without-ssl'; echo '[zig] WARNING: no TLS backend detected, configuring --without-ssl (override with -Dconfigure-arg=--with-openssl)'; fi; ");
    append(a, &cmd, "  echo \"[zig] auto-selected TLS option: $TLS_OPT\"; ");
    append(a, &cmd, "fi; ");
    append(a, &cmd, "\"$ROOT/configure\" --prefix=\"$PREFIX\" $TLS_OPT");
    for (extra_args) |arg| {
        append(a, &cmd, " '");
        for (arg) |c| {
            if (c == '\'') {
                append(a, &cmd, "'\\''");
            } else {
                cmd.append(a, c) catch @panic("oom");
            }
        }
        append(a, &cmd, "'");
    }
    append(a, &cmd, "; fi");

    return cmd.toOwnedSlice(a) catch @panic("oom");
}

fn buildMakeShell(
    b: *std.Build,
    build_dir: []const u8,
    jobs: []const u8,
    target: []const u8,
) []const u8 {
    const a = b.allocator;
    var cmd: std.ArrayList(u8) = .empty;
    defer cmd.deinit(a);

    append(a, &cmd, "set -e; ROOT=\"$(pwd)\"; ");
    appendf(a, &cmd, "BDIR=\"$ROOT/{s}\"; ", .{build_dir});
    append(a, &cmd, "if [ ! -f \"$BDIR/Makefile\" ]; then echo \"[zig] missing $BDIR/Makefile; run configure first\"; exit 1; fi; ");
    appendf(a, &cmd, "cd \"$BDIR\"; echo \"[zig] make {s}\"; make ", .{target});
    if (jobs.len > 0) {
        appendf(a, &cmd, "-j{s} ", .{jobs});
    } else {
        append(a, &cmd, "-j$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4) ");
    }
    appendf(a, &cmd, "{s}", .{target});

    return cmd.toOwnedSlice(a) catch @panic("oom");
}

fn append(a: std.mem.Allocator, buf: *std.ArrayList(u8), s: []const u8) void {
    buf.appendSlice(a, s) catch @panic("oom");
}

fn appendf(a: std.mem.Allocator, buf: *std.ArrayList(u8), comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.allocPrint(a, fmt, args) catch @panic("oom");
    defer a.free(s);
    buf.appendSlice(a, s) catch @panic("oom");
}
