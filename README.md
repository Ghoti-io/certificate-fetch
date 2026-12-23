# Ghoti.io Certificate Fetch

Fetches the revocation evidence a TLS handshake waits for (`GCFETCH`). When
[tls](https://github.com/Ghoti-io/tls) suspends a handshake because it needs an
OCSP response or a CRL, this library gets it from the address the certificate
names, hands it over, and lets the handshake go on. It judges nothing:
[certificate](https://github.com/Ghoti-io/certificate) decides what the evidence
is worth. It is part of the [Ghoti.io suite](https://github.com/Ghoti-io/suite).

## Status

**In development.** What *Scope* lists is implemented, for servers and for
clients. No interface is stable until the suite's first release.

## The rule it is built round

**Plain HTTP, no proxy, no connection pool, no TLS.** A fetch over TLS would have
another certificate to check, which could need a fetch of its own. Nothing here is
signed or trusted by the way it arrived: the evidence carries its own signature.
[net](https://github.com/Ghoti-io/net), which it is built on, can do all of these
things, so a gate over the compiled library (`make check-reach`) holds the rule.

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

## Where it sits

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

## Dependencies

- `cutil`, for the allocator, the event loop and its timers, and the lock.
- `certificate`, for the requests to make and the addresses a certificate names.
- `tls`, for what a suspended handshake wants, and to hand over the answers.
- `http`, for the HTTP/1.1 codec.
- `net`, for dialing, connections, deadlines and the memory budget.

pkg-config is the only way the library finds another; a dependency it cannot
find is a hard error naming the fix.

## Example

```c
#include <ghoti.io/certificate-fetch/certificate-fetch.h>
#include <ghoti.io/net/net.h>

/* Has client certificates that name a CRL or an OCSP responder checked against
 * what is there. `tls` is the server's TLS configuration, and `settings` the
 * settings its listener will be given. */
GCFETCH_Result fetch_evidence(GNIO_Server * server, GTLS_ContextConfig * tls,
    GNIO_TlsSettings * settings, GCFETCH_Fetcher ** fetcher) {
  GCFETCH_Config config;
  gcfetch_config_default(&config);
  config.budget = gnio_server_budget(server);
  GCFETCH_Result result = gcfetch_create(&config, fetcher);
  if (result == GCFETCH_OK) {
    tls->revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    settings->fetcher = gcfetch_tls_fetcher(*fetcher);
  }
  return result;
}
```

A client is the same, with the settings of the endpoint its dialer uses. When the
connections are gone, call `gcfetch_destroy`, and do so before the budget's owner
is destroyed. `examples/fetch_evidence.c` has this function in a program, and
`make examples` builds it.

## The API so far

- `core.h`: `GCFETCH_Result`, the result vocabulary every Ghoti.io library
  shares, and `gcfetch_result_string`; the version of the linked library
  (`gcfetch_version_string`, `gcfetch_version_number`) beside the `GCFETCH_VERSION_*`
  macros of the headers.
- `allocator.h`: `GCFETCH_Allocator`, which is cutil's `GCU_Allocator`, and
  `gcfetch_allocator_default`.
- `fetcher.h`: `GCFETCH_Fetcher`, made from a `GCFETCH_Config` by
  `gcfetch_create` and given to a TLS configuration by `gcfetch_tls_fetcher`;
  `GCFETCH_Settings`, the bounds on time, size and number, which
  `gcfetch_configure` changes while it runs; `gcfetch_counts`, what it has done;
  and `gcfetch_quiesce` and `gcfetch_destroy`.
- `certificate-fetch.h` includes everything.

The design is in
[documentation/design.md](documentation/design.md).

## Building

```bash
export PKG_CONFIG_PATH="<prefix>/share/pkgconfig"
make test PREFIX=<prefix>
```

`<prefix>` holds the dependencies, installed by the suite's `install.sh` or by
each library's `make install PREFIX=<prefix>`. Pass `PREFIX` on every make: it
is also what gives the built programs their run path. Once installed, a program
links with `pkg-config --cflags --libs ghoti.io-certificate-fetch-0`.

`make test` runs the unit tests and the gates: every exported symbol carries
the version namespace (`check-symbols`), strict-aliasing warnings are armed
(`check-aliasing`), every compile rule records its flags (`check-stamps`), the
library includes and links nothing but its declared dependencies
(`check-edges`), it can reach no TLS, proxy or pool of `net`'s (`check-reach`),
the hardening flags are in effect and the library binds its
symbols when it is loaded (`check-harden`), the examples build, and the
ASan+UBSan test programs build (`check-sanitizer-build`). `make test-asan` and
`make test-valgrind` run the tests under the sanitizers and Valgrind, and
`make fuzz` runs the fuzz harness (it needs clang). `make help` lists every
target.

## License

LGPL-3.0-only. `COPYING` holds the GPL-3.0 and `COPYING.LESSER` the LGPL-3.0
that is written as additional permissions on top of it. Contributions are not
being accepted at this time; `CONTRIBUTING.md` says why. `SECURITY.md` says how
to report a vulnerability.
