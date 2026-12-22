# Ghoti.io Certificate Fetch

Fetches the revocation evidence a TLS handshake waits for (`GCFETCH`). When
[tls](https://github.com/Ghoti-io/tls) suspends a handshake because it needs an
OCSP response or a CRL, this library gets it from the address the certificate
names, hands it over, and lets the handshake go on. It judges nothing:
[certificate](https://github.com/Ghoti-io/certificate) decides what the evidence
is worth. It is part of the [Ghoti.io suite](https://github.com/Ghoti-io/suite).

## Status

**Scaffold only.** Nothing under *Scope* is implemented here yet. The library
builds, installs, reports its version, and carries the suite's result
vocabulary and allocator, and its gates and test harnesses are in place for the
code to come, which moves here from `http-server`. No interface is stable until
the suite's first release.

## The rule it is built round

**Plain HTTP, no proxy, no connection pool, no TLS.** A fetch over TLS would have
another certificate to check, which could need a fetch of its own. Nothing here is
signed or trusted by the way it arrived: the evidence carries its own signature.
[net](https://github.com/Ghoti-io/net), which it is built on, can do all of these
things, so a gate over the compiled objects will hold the rule.

## Scope

What the library is for, as planned:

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

It depends on `cutil` today, for the allocator. A library is declared as a
dependency only once code here calls into it, so each of these is added by the
commit that first does:

- `certificate`, for the requests to make and the addresses a certificate names.
- `tls`, for what a suspended handshake wants, and to hand over the answers.
- `http`, for the HTTP/1.1 codec.
- `net`, for dialing, connections, deadlines and the memory budget.

pkg-config is the only way the library finds another; a dependency it cannot
find is a hard error naming the fix.

## Example

```c
#include <ghoti.io/certificate-fetch/certificate-fetch.h>

#include <stdio.h>

int main(void) {
  printf("Ghoti.io Certificate Fetch %s (0x%06x)\n", gcfetch_version_string(),
      gcfetch_version_number());
  return 0;
}
```

`examples/version.c` is this program; `make examples` builds it.

## The API so far

- `core.h`: `GCFETCH_Result`, the result vocabulary every Ghoti.io library
  shares, and `gcfetch_result_string`; the version of the linked library
  (`gcfetch_version_string`, `gcfetch_version_number`) beside the `GCFETCH_VERSION_*`
  macros of the headers.
- `allocator.h`: `GCFETCH_Allocator`, which is cutil's `GCU_Allocator`, and
  `gcfetch_allocator_default`.
- `certificate-fetch.h` includes everything.

The design, and the conventions the code to come will follow, are in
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
(`check-edges`), the hardening flags are in effect and the library binds its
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
