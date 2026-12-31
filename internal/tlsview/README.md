# TLS request visibility: unfinished

This package reads the method, host and path of the requests that programs
send over TLS, before they are encrypted. Work on it stopped before it was
connected to the agent: nothing uses it, and `tls_visibility` in a policy still
has no effect.

## Why not eCapture

eCapture v2.12.2 (Apache-2.0) was tried in a VM with kernel 7.0:

- It writes whole requests to its output, with headers, query strings and
  bodies. Those must be dropped before anything is stored.
- It needs a process for each kind of library, and one for each Go program.
- Its code is in `internal/` packages, so it can't be used as a library.
- It took about 5 seconds to start in the (slow) VM.

## What there is

- `bpf/probe.c`: the kernel's part. Uprobes on `SSL_write`, `SSL_write_ex`,
  `gnutls_record_send` and Go's `crypto/tls`. It skips the bodies of HTTP/2
  requests by itself. `scripts/build-probe.sh` compiles it to `probe.o`, and
  with `--check` compares that with the source.
- `inspect.go`: finds those functions in a file, also in Go programs without
  symbols.
- `finder.go`: finds programs and libraries as processes start and connect, and
  attaches the probes.
- `stream.go`: decodes HTTP/1 and HTTP/2, with unit tests and a fuzz test.
- `manual_test.go`: prints what the machine's programs send.

## What was seen

Tried by hand on kernel 6.18 against a local server, with secrets in headers,
query strings and bodies: curl (HTTP/1 and HTTP/2), git, Python, Node, and Go
programs with and without symbols were all read, and no secret was in the
output. The first request of a program that never ran before can be missed,
because attaching takes a few milliseconds.

## What is left

- **Uploads get slower.** Sending 700 MB with curl to a local server took 1.3
  instead of 0.8 seconds with HTTP/1, and 4.7 instead of 1.4 with HTTP/2. For
  HTTP/2, the probes' own code takes only about 1 µs for each write, so most of
  the time goes somewhere else. The cause isn't known yet.
- GnuTLS hasn't been seen to work: the git that was tried uses OpenSSL.
- Containers, and kernels other than 6.18, haven't been tried. Kernels 6.11 to
  6.13 are refused, because probes on returns can stop programs in containers.
- There are no tests for `inspect.go` and `finder.go`.
- The agent, report, events, documentation and hosted tests know nothing of it.
- Programs with other TLS libraries, such as rustls, Java's or a BoringSSL
  without symbols, can't be read. The report should name them.
