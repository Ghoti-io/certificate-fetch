# Certificate Fetch: design

**Status:** in development. *What exists* says what can be used today.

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
things, so `make check-reach` holds the rule: it reads the symbols the built
library takes from the other Ghoti.io libraries, and refuses one that is not on
its list. A dial's endpoint and its route are fields and not symbols, so it reads
the source for those.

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

| Library | For |
| --- | --- |
| `cutil` | the allocator, the event loop and its timers, the lock, and the socket address |
| `certificate` | the requests to make, and the addresses a certificate names |
| `tls` | what a suspended handshake wants, and where the answers go |
| `http` | the HTTP/1.1 codec |
| `net` | dialing, connections, the memory budget, and the classes of address with the rule that judges one |

`make check-edges` enforces the list: an `#include` of another Ghoti.io library,
or a `NEEDED` entry for one, that is not declared fails the build.

## How a fetch works

The URLs are text a stranger's certificate chose, which is why every rule below
is as strict as it is.

**The URL reader** (`src/fetch/url.c`) takes `http:` (any case) and nothing
else. The whole URL is at most 2,048 octets, every one of them printable
ASCII (0x21 to 0x7E), with no `#` and no backslash; there is no userinfo
(any `@` in the authority refuses it). The host is 1 to 253 octets and is
one of three things: a registered name (RFC 3986 `reg-name`, with no
percent-encoding, because the host is dialed as written and never decoded);
a dotted-quad IPv4 address (four decimal octets, no leading zeros); or a
bracketed IPv6 address read by the RFC 3986 grammar, an embedded IPv4 tail
allowed and a zone refused. A name whose last label is a number is refused
unless it is a dotted quad, so that the spellings a resolver reads as an
address (`127.1`, `2130706433`, `0x7f.1`, `010.0.0.1`) are not let through as
names. The port is decimal 1 to 65,535 (an empty port is refused where RFC
3986 would allow it), and 80 when absent. The path and query are RFC 3986
`path-abempty` and `query`, carried as written: `pchar`, `/` and `?`, every
`%` followed by two hex digits, which is what an origin-form request target
is (RFC 9112 section 3.2.1) and refuses `"<>^`{|}[]` and the escape `%zz`.
A URL the reader refuses is never dialed and never written into a request,
so no octet of it can end a line, change the host a request names from the
host that was dialed, or reach another scheme.

What the reader does not decide is where a name leads. A name resolves to
whatever the resolver says when it is dialed, so the decision about
loopback, private, link-local and metadata addresses is made on the resolved
address, by the address rule below, and not on the text.

**The request** (`src/fetch/request.c`) has `Host`, which is the URL's
authority as it was written (RFC 9112 section 3.2: a port is there when the
URL gave one, `:80` included, and not when it did not), `Connection: close` and
`User-Agent` (what the caller chose) and, by kind, `Accept:
application/pkix-crl` for a CRL or `Content-Type: application/ocsp-request`
and `Content-Length` for a POST: no credential, cookie, proxy field or
`Accept-Encoding`. An OCSP request is a GET when the URL the certificate
library writes for it (the responder's URL, a slash and the standard base64
of the request, with `+`, `/` and `=` percent-encoded) is at most 255 octets
(RFC 5019 section 5), counting the `/` that the request adds when the URL has a
query and no path, and otherwise a POST of the request to the responder's
URL as written. A CRL is a GET of the URL as written.

**The exchange** (`src/fetch/exchange.c`) is one request and its response over
HTTP/1.1. It does no I/O. The request is written whole when the exchange is
made, so a connection carries one and there is no call that could ask a second:
nothing a responder sends can be read as the answer to another request, and
octets that follow a response are not read at all. The response is parsed by the
`http` codec with the head held to `max_response_head_bytes` and the content to
the bound of the want. It reports each head (an interim head, `100` and the other
1xx, as one of its own) and the content as it arrives; a response that is
malformed, past a bound, a switch of protocol, or a body whose framing was cut
short is reported as cut, never as a short answer that looks whole. That holds
for a body with a `Content-Length` (the connection ended before the length) and
for a chunked body (it ended before the last chunk). It does not hold for a body
that has neither: its end is the end of the connection (RFC 9112 section 6.3), so
a connection cut at any point looks like a whole body, and nothing in the protocol
can tell the two apart. What guards that case is the bound on the answer, and the
check the handshake makes of the bytes it is handed (a CRL or OCSP response that
was cut does not parse or verify). It has no deadlines: the core keeps them.

**Where a fetch may go** is decided on the address, because the URL cannot say:
whoever can have a certificate issued that chains to the configured anchors
chooses the host and the port, and a name resolves to whatever the resolver says
when it is dialed. The classes of address and the rule are `net`'s (`address.h`):
a rule of zero allows public addresses only, and an operator with a private CA
allows the classes its responders live in, and nothing else. The core applies the
rule to a URL whose host is an address literal, before the dial. What a name
resolves to is judged by the dialer's resolver, by the same rule, before anything
is connected to (`gnio_resolver_judged`): every address in both families, and one
that is refused refuses the name.
The optional allow callback is given the parsed host and port, before resolution,
for an operator who names hosts.

**URLs that are not fetched.** A certificate often lists an `ldap:` URL, and
sometimes `https:` or `file:`, beside the `http:` URL of the same list or
responder. Only an `http:` URL is read by the URL reader (`src/fetch/url.c`),
so the others are skipped without being dialed, resolved or counted as an
error, and the check goes on with the next URL, in the order the certificate
lists them. When no URL is left, the fetch ends as unavailable, and the
context's revocation mode decides: `hard` refuses the certificate, `soft`
accepts it and records that the check could not be made. An `ldap:`-only
certificate is therefore the same case as a certificate with no URL at all.
The reader's strictness is fixed, with no switches; a corpus of the URLs of
real certificates (`tests/data/urls/cert-urls.txt`, extracted by
`tools/extract-cert-urls.sh`) is read in full by the tests.

**The core** (`src/fetch/fetch.c`) is one per event loop and does no I/O of
its own: connections, the budget and the calendar are ports its caller
supplies, and it is told the time.

- A want's URLs are tried in order, at most eight for one want, each with
  its own clock (`url_ms`, from the moment the want is attached to
  that URL's fetch, so a want that joins a fetch already running has the
  whole of it and not what the first waiter has left); a suspension has
  `fetch_ms` in all. At that time every want still
  open is made unavailable and the handshake resumes. The handshake is
  never resumed with a want open.
- Only a `200` is an answer, with a body of at least one octet. A redirect
  is not followed: its status fails the URL and the next one is tried, and
  nothing in the response (a `Location`, a `Content-Type`) is read. Interim
  responses (RFC 9110 section 15.2: `100`, `102`, `103`) are read past, up to
  eight before the final one; a `101` ends the exchange. The bytes handed
  to the handshake are the content as the responder framed it, so a response
  with a `Transfer-Encoding` other than `chunked` alone, or a
  `Content-Encoding` other than `identity`, is refused: the request offers no
  coding (no `Accept-Encoding`, which is what an origin may take as leave to
  send any), and what comes back in one is not something to decode here.
- Fetches are shared: a want whose URL, kind, request and bound match one in
  flight on the loop joins it. A want that carries a nonce is never shared,
  because the answer is for that request alone. The waiters are counted, and
  a fetch with none left is closed at once.
- At most `max_fetches_per_loop` fetches run, and one suspended
  handshake has at most four of its own running (what it wants beyond that
  waits its turn and does not hold back the wants of others), so one
  handshake cannot take every dial. A want that is not a joiner waits in a
  first-in first-out queue under its suspension's clock, and is admitted when
  a fetch ends, a want is canceled, or the budget eases; a budget that is
  pressed is looked at again every fifty milliseconds, which
  `gcfetch_core_next_deadline` reports.
- A connection is named to the ports by a number the core never gives to a
  second fetch. A port may report that a dial succeeded or failed from
  inside `open` (the core finishes the open first and then acts on it); what
  it reports for a connection the core has finished with is ignored, which
  is what a late byte or a reset after a close is.
- Time never runs backward in the core: a call given an earlier time than one
  before it is run at the later, so the lists of deadlines, which are
  appended to, stay in order and the next deadline is the head of one.
- The answer buffer grows with arrival, never to a declared length, and what
  it holds is charged to the budget and to `max_bytes_in_flight`
  as it grows; growth the budget refuses fails the URL.
- A host that cancels (its connection ended) during any callback is safe:
  what the core walks it takes off its lists first. A cancel ends its
  suspension before it releases anything, so nothing it asked for is
  admitted in the slots it frees, its host is not called, and what waited for
  a slot is admitted on the clock the caller gave. A fetch that is being
  delivered is freed by the delivery, never by a cancel in a callback.
- A want whose URL is not `http:`, or that the caller marked not to be
  fetched, or that the optional allow callback refuses, is never dialed.

**The fetcher** (`src/fetcher.c`) joins the core to `net` and to a handshake. It
is the `GNIO_TlsFetcher` a TLS configuration is given.

- **On the connection's own loop.** Everything a waiting handshake needs runs on
  the loop its connection runs on, which is asked of the connection
  (`gnio_conn_loop`) and never of the thread, since a thread may run more than one.
  Each loop has a record, with a core and a timer. The dialer, the budget, the
  count of answer bytes, the counts and the settings are shared by the loops.
- **A record lives while there is work.** It is made when a handshake is suspended
  and freed on its loop when no handshake, fetch, dial or timer is left. So an idle
  fetcher holds nothing of the budget but its dialer, and `gcfetch_quiesce` gives
  that back; the next fetch makes another. A record is given back before it stops
  being counted, because an owner may destroy the budget as soon as nothing is.
- **Dials.** Each fetch is a dial of its own, bounded by the URL's clock as it was
  when the fetch began, whoever joins the fetch later. A dial that is canceled is
  reported by nothing, so its record is freed by the cancel.
- **What cannot be fetched is said at once.** With no memory for a record, or no
  loop, every want is made unavailable and the handshake goes on: a fetch that
  cannot be made never holds one up.
- **New settings** (`gcfetch_configure`) are taken by each loop before its next
  suspension, and the cap on bytes, which the loops share, at once. No fetch is
  ended by them.
- **The counts** are kept by the cores and added to the fetcher's when the
  outermost call on a loop returns, so they outlive the records and are read from
  any thread.

## What exists

- `core.h`: `GCFETCH_Result`, with `gcfetch_result_string`, and the version. The
  results are the ones every Ghoti.io library shares, in the same order, and after
  them `GCFETCH_ERR_REFUSED`, for a fetcher destroyed while it has work. The version
  and the symbol namespace token are generated from the Makefile, so the token in
  every exported symbol is the one that names the shared library, the pkg-config
  file and the install directory.
- `allocator.h`: `GCFETCH_Allocator`, cutil's `GCU_Allocator` under this
  library's name, and `gcfetch_allocator_default`.
- `fetcher.h`: the fetcher, its configuration, its bounds (`GCFETCH_Settings`) and
  its counts, for servers and clients. *How a fetch works* is all reached through
  it.

## How it is tested

The unit tests run the core on connections and a clock of their own, so every
order of events is a test and none waits. The fetcher's tests
(`tests/unit/test_fetcher.cpp`) are of real connections: a listener and a dialer of
`net`'s that speak TLS to each other, one of them checking the other, and a
responder on the loopback interface that the certificates' URLs lead to. One thread
runs every loop, so which connection is on which loop is the test's to say. The
certificates, the list and the OCSP answer are OpenSSL's
(`tools/make-revocation-fixtures.sh`), so what is accepted there is not this
suite's own writing read back. A fuzz harness each for the entry
points and for the fetcher has a corpus that `make test` replays, and
`make check-alloc-sweep` refuses every allocation of every corpus file in turn.

`make check-defects` plants one defect at a time in a copy of the tree and fails
unless the test written for it fails, naming it. They are:

- **The settings**: a bound of zero taken as none; a CRL cap, or a URL clock, that
  another bound keeps from being reached; a response head with no most.
- **The URL reader**: the scheme compared short of its first letter; a numeric
  host that is not a dotted quad, a percent-encoded host, an IPv6 address that is
  not one, a path outside RFC 3986 or a URL past 2,048 octets taken.
- **The request**: a `Host` that drops the port; a GET one octet past 255, or a
  POST one octet short; another agent sent than the one chosen.
- **The exchange**: a body ended short reported whole; the head or the content
  past its bound; octets after the end of a response read as more of it. A second
  request on one connection has no plant, because there is no call to make one.
- **Where it goes**: a literal address dialed unjudged, or judged by another
  rule; the allow callback ignored, or given the URL's text; a proxy taken from
  the environment; a redirect followed; TLS offered.
- **Sharing and the queue**: a fetch shared across a nonce, a bound or a kind; a
  cap, a queue or a handshake's share not kept; a queue served last in first out,
  or jumped by a new want.
- **Bounds and time**: a length, a bound, the limit on bytes or the CRL cap off
  by one or unapplied; a joiner given the first waiter's clock; a pressed budget
  never looked at again; new settings not taken, or their deadlines out of order.
- **Events**: a cancel that admits on a clock of zero, admits its own wants, or
  frees a fetch under its own delivery; a dial reported from inside `open` acted
  on too early or never; a late event taken for a new connection's; a want closed
  twice, or a handshake resumed with one open.
- **Answers**: one interim response allowed, or any number; a coded response taken
  for the answer; a write failure waited out; an answer refused for memory taken
  as a verdict on the URL.

- **The fetcher**: a loop taken from the thread, or found only for a listener's
  connection; a fetch, a dial or a connection left by a handshake that ended; the
  budget, the shared cap or a clock not applied, or new ones not taken; a record or
  a dial leaked when memory runs out; a name or a literal judged by another rule;
  each count lost, swapped or added twice; settings, an agent or a resolver taken
  unchecked; one destroyed while it has work.

Some of these are planted twice, once for a unit test and once for an invariant of
the fuzz harness.

## Conventions

- **Results.** A function that can fail returns `GCFETCH_Result`; zero is
  success. Output parameters come last. On failure one that receives an object is
  NULL, and nothing is left allocated for the caller to free.
- **Allocation.** Everything allocated for a caller goes through the allocator
  the caller gave, NULL meaning `gcfetch_allocator_default()`, and is freed by
  the matching `_free` or `_destroy`. Nothing calls `malloc` directly.
- **Limits.** Every quantity a peer or an input can make unbounded has a cap, in
  `GCFETCH_Settings` where an operator may want another value and a fixed one
  where not. Past a cap the URL fails and the next is tried; an answer is never
  cut to fit.
- **Threads.** An object is used from one thread at a time unless its header
  says otherwise.
- **Names.** Every public type, function and macro starts with `GCFETCH_` or
  `gcfetch_`, and every exported symbol is renamed into the version namespace in
  `namespace.h`.
