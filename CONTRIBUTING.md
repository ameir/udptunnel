# Contributing to udptunnel

Thanks for taking a look. udptunnel is deliberately small: a Linux-only,
userspace, point-to-point UDP tunnel with a weak client allow-list and no
crypto. Please keep changes within that scope.

## Before you send a change

Run all of these from the repository root; they must be clean:

```sh
gofmt -l .            # prints files needing formatting; must print nothing
go vet ./...          # must report nothing
go test -race ./...   # must pass
```

The Go toolchain floor is `go 1.25` (see `go.mod`). If you touch a parser that
handles network input, also smoke the matching fuzz target:

```sh
go test -run '^$' -fuzz FuzzParseAuthMessage -fuzztime 30s ./...
```

(CI runs 30 s each of `FuzzParseAuthMessage`, `FuzzParseAssignMessage`,
`FuzzParseRouteGet`, and `FuzzIPPacketAccessors`.)

If you touch `build.sh` or release packaging, check its output:

```sh
./build.sh
./dist/udptunnel-amd64 -version
```

If you touch the datapath or UDP batching, also run the datapath
microbenchmarks (`BenchmarkAcceptInbound*`, `BenchmarkCoalesce`,
`BenchmarkWriteBatch`, `BenchmarkCompactGSO`, `BenchmarkGSOBuild`, `BenchmarkFilter`,
`BenchmarkParseAuthMessage` in `tunnel_bench_test.go`, and the `tun` package benchmarks in `tun/gso_test.go`) once to make sure you
have not regressed the hot path:

```sh
go test -run '^$' -bench . ./...
```

For end-to-end throughput benchmarks against userspace WireGuard, use
`docs/BENCHMARKS.md` and `scripts/bench/compare.sh` (see its header).

## What we look for

* **One focused change per commit**, with an imperative subject line (for
  example, "route: resolve the path the kernel actually uses").
* **A test for every bug fixed.** The datapath, config parsing, session
  bookkeeping, and allocation-sensitive hot paths all have direct tests; add
  to them rather than around them.
* **No new per-packet allocations** on the forwarding path unless you measure
  and justify them. Several tests assert `0 allocs/op`.
* **Linux only.** Do not add abstractions for other operating systems without
  agreeing the scope first.

## Reporting bugs

Include:

* the output of `udptunnel -h` (none — it takes a config path) is not useful;
  instead include the startup config the daemon logs (secrets are redacted),
  the `BinaryVersion`/`BinaryGitCommit` lines, and the relevant log lines;
* the exact `ip link`, `ip addr`, and `ip route` output around the failure;
* your kernel version (`uname -r`), distribution, and whether you ran as root.

## Security

Do not file security-sensitive reports as public issues; see
[SECURITY.md](SECURITY.md).
