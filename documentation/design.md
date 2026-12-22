# Certificate Fetch: design

**Status:** design. The library is a scaffold: apart from *What exists*, this
document describes what is planned, and none of it is implemented yet.

## Purpose

Fetches the revocation evidence a TLS handshake waits for (`GCFETCH`). When
[tls](https://github.com/Ghoti-io/tls) suspends a handshake because it needs an
OCSP response or a CRL, this library gets it from the address the certificate
names, hands it over, and lets the handshake go on. It judges nothing:
[certificate](https://github.com/Ghoti-io/certificate) decides what the evidence
is worth. It is part of the [Ghoti.io suite](https://github.com/Ghoti-io/suite).

## The rule

**Plain HTTP, no proxy, no connection pool, no TLS.** A fetch over TLS would have
another certificate to check, which could need a fetch of its own. Nothing here is
signed or trusted by the way it arrived: the evidence carries its own signature.
[net](https://github.com/Ghoti-io/net), which it is built on, can do all of these
things, so a gate over the compiled objects will hold the rule.

## Layering

The Ghoti.io network libraries are built in four layers:

1. **Operating-system primitives** in
   [cutil](https://github.com/Ghoti-io/cutil): sockets, the event loop, and the
   system resolver.
2. **Codecs**, one library per protocol family, with no I/O: bytes in and bytes
   out, testable and fuzzable without a network. `http`, `tls` and
   [dns](https://github.com/Ghoti-io/dns) are codecs.
3. **The connection layer**, `net`: dialing, listening, byte streams,
   deadlines, memory accounting and TLS wrapping. It holds nothing specific to
   one protocol.
4. **Runtimes**, one per protocol and role, each a codec joined to `net`:
   [http-server](https://github.com/Ghoti-io/http-server),
   [http-client](https://github.com/Ghoti-io/http-client) and
   [dns-client](https://github.com/Ghoti-io/dns-client).

This library sits between layers 3 and 4: it is built on `net`, `tls`, `http` and
`certificate`, and the runtimes that check certificates, `http-server` and
`http-client`, use it. It depends on neither.

## Scope

- **One entry point.** The interface a server or a client installs for its TLS
  connections. There is no public way to make a request of one's own: an
  application that needs HTTP uses
  [http-client](https://github.com/Ghoti-io/http-client).
- **Requests.** One GET or POST for each piece of evidence, with a bounded answer
  and a deadline, trying the addresses a certificate names in turn.
- **Sharing.** Handshakes that wait for the same evidence share one fetch.
- **Where it may go.** The address comes out of a stranger's certificate, so by
  default only public addresses are connected to, each judged after the name is
  looked up and before it is connected to.

## Why it is a library of its own

Both a server that checks its clients' certificates and a client that checks its
servers' need it. Inside `http-server`, a client could not use it without
depending on a server. Inside `http-client`, every server would load a whole
client, and answer to its changes, for one plain exchange. The cost is a second,
small HTTP/1.1 exchange beside `http-client`'s engine; both read responses with
`http`'s parser, and this one does one exchange and no more, on purpose.

## Dependencies

It depends on `cutil` today, for the allocator. A library is declared as a
dependency only once code here calls into it, so each of these is added by the
commit that first does:

- `certificate`, for the requests to make and the addresses a certificate names.
- `tls`, for what a suspended handshake wants, and to hand over the answers.
- `http`, for the HTTP/1.1 codec.
- `net`, for dialing, connections, deadlines and the memory budget.

`make check-edges` enforces the declared list: an `#include` of another
Ghoti.io library, or a `NEEDED` entry for one, that is not declared fails the
build.

## What exists

- The result vocabulary, `GCFETCH_Result`, with `gcfetch_result_string`. It is the
  one every Ghoti.io library shares, in the same order; nothing returns a
  result yet, and a code this library comes to need is added before
  `GCFETCH_RESULT_COUNT`.
- The version: `GCFETCH_VERSION_MAJOR`, `_MINOR`, `_PATCH`, `_STRING` and
  `_NUMBER` for the headers, and `gcfetch_version_string` and
  `gcfetch_version_number` for the linked library. The version and the symbol
  namespace token are generated from the Makefile, so the token in every
  exported symbol is the one that names the shared library, the pkg-config file
  and the install directory.
- `GCFETCH_Allocator`, cutil's `GCU_Allocator` under this library's name, and
  `gcfetch_allocator_default`.
- Unit tests of all of the above; a fuzz harness, `tests/fuzz/fuzz_core.cpp`,
  that drives the same entry points until the first function that reads input
  brings a harness for its format; and the gates `make test` runs.

## Conventions the code will follow

- **Results.** A function that can fail returns `GCFETCH_Result`; zero is
  success. Output parameters come last and are written only on success, and on
  failure nothing is left allocated for the caller to free.
- **Allocation.** Everything allocated for a caller goes through the allocator
  the caller gave, NULL meaning `gcfetch_allocator_default()`, and is freed by
  the matching `_free` or `_destroy`. Nothing calls `malloc` directly.
- **Limits.** Every quantity a peer or an input can make unbounded gets a cap
  in a `GCFETCH_Limits` structure with a `gcfetch_limits_default()` initializer,
  added with the first code that meets such a quantity. Exceeding a cap is
  `GCFETCH_ERR_LIMIT`, never a silent truncation.
- **Threads.** An object is used from one thread at a time unless its header
  says otherwise.
- **Names.** Every public type, function and macro starts with `GCFETCH_` or
  `gcfetch_`, and every exported symbol is renamed into the version namespace in
  `namespace.h`.
