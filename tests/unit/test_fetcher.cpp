/**
 * @file
 *
 * The fetcher end to end: a handshake whose certificate names a list or a
 * responder is suspended, what it names is fetched over a real socket, and the
 * handshake goes on with what came back. The certificates name `crl.test` and
 * `ocsp.test`, which lead to a responder of the test's.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "counting_allocator.h"
#include "fetch_rig.h"

#include <algorithm>
#include <atomic>

using fetchrig::Client;
using fetchrig::Identity;
using fetchrig::Rig;
using fetchrig::fx;
using responder::Responder;

namespace {

const std::function<std::string(const std::string &)> kHold =
    [](const std::string &) { return std::string("\x01hold"); };

// The head of an answer that never ends.
const std::function<std::string(const std::string &)> kPart =
    [](const std::string &) {
      return std::string("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"
                         "partial\x01hold");
    };

void LongClocks(Rig & r) {
  r.config.settings.url_ms = 20000;
  r.config.settings.fetch_ms = 20000;
}

using std::chrono::steady_clock;

int MsSince(steady_clock::time_point from) {
  return static_cast<int>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          steady_clock::now() - from)
          .count());
}

// ---- What a server fetches -----------------------------------------------------------

TEST(Fetcher, AServerFetchesTheListAClientsCertificateNames) {
  Rig r;
  r.mode = GTLS_REVOCATION_HARD;
  r.Start();
  ASSERT_TRUE(r.Serve(&fx().good));
  ASSERT_EQ(r.reports.size(), 1u);
  EXPECT_EQ(r.reports[0].summary, GTLS_REVOCATION_CHECKED);
  EXPECT_EQ(r.reports[0].outcome[0].source, GCERT_SOURCE_FETCHED);
  // The responder is the first URL, and answers 404; the list is the second.
  const std::vector<std::string> lines = r.resp.Lines();
  ASSERT_EQ(lines.size(), 2u);
  EXPECT_NE(lines[0].find("/ocsp"), std::string::npos) << lines[0];
  EXPECT_EQ(lines[1], "GET /ca.crl HTTP/1.1");
  // Two connections, one for each: none is kept for a second use.
  EXPECT_EQ(r.resp.accepted.load(), 2);
  EXPECT_EQ(r.names.asked,
      (std::vector<std::string>{"ocsp.test", "crl.test"}));
}

TEST(Fetcher, ARevokedClientIsRefused) {
  Rig r;
  r.Start();
  EXPECT_FALSE(r.Serve(&fx().revoked));
  EXPECT_EQ(r.resp.Count("/ca.crl"), 1);
  EXPECT_EQ(r.refused, 1);
}

TEST(Fetcher, AnOcspAnswerDecidesWithoutAList) {
  Rig r;
  r.mode = GTLS_REVOCATION_HARD;
  r.resp.answer = [](const std::string &) {
    return Responder::Ok(fx().ocsp_answer);
  };
  r.Start();
  ASSERT_TRUE(r.Serve(&fx().ocsp));
  ASSERT_EQ(r.reports.size(), 1u);
  EXPECT_EQ(r.reports[0].summary, GTLS_REVOCATION_CHECKED);
  EXPECT_EQ(r.reports[0].outcome[0].source, GCERT_SOURCE_FETCHED);
  EXPECT_EQ(r.resp.accepted.load(), 1);
}

// An answer that arrives whole and decides nothing, here one about another certificate,
// has `tls` ask a second time in the same handshake, for the lists only.
TEST(Fetcher, AnAnswerThatDecidesNothingIsFollowedByTheList) {
  for (const bool revoked : {false, true}) {
    SCOPED_TRACE(revoked);
    Rig r;
    r.mode = GTLS_REVOCATION_HARD;
    r.resp.answer = [](const std::string & request) {
      return Responder::Ok(request.find("/ca.crl") == std::string::npos
              ? fx().ocsp_answer
              : fx().crl);
    };
    r.Start();
    EXPECT_EQ(r.Serve(revoked ? &fx().revoked : &fx().good), !revoked);
    EXPECT_EQ(r.resp.Count("/ca.crl"), 1);
    if (!revoked) {
      ASSERT_EQ(r.reports.size(), 1u);
      EXPECT_EQ(r.reports[0].summary, GTLS_REVOCATION_CHECKED);
      EXPECT_EQ(r.reports[0].outcome[0].source, GCERT_SOURCE_FETCHED);
    }
  }
}

// ---- What a client fetches -----------------------------------------------------------

TEST(Fetcher, AClientFetchesTheListAServersCertificateNames) {
  Rig r;
  r.client_checks = true;
  r.mode = GTLS_REVOCATION_HARD;
  r.server_identity = &fx().good;
  r.Start();
  std::unique_ptr<Client> c = r.Connect(nullptr);
  ASSERT_TRUE(r.Pump([&] { return c->Done(); }));
  EXPECT_TRUE(c->served) << "[check: fetch-for-a-client]";
  EXPECT_EQ(c->report.summary, GTLS_REVOCATION_CHECKED);
  EXPECT_EQ(r.resp.Count("/ca.crl"), 1);
}

TEST(Fetcher, AClientRefusesARevokedServer) {
  Rig r;
  r.client_checks = true;
  r.server_identity = &fx().revoked;
  r.Start();
  std::unique_ptr<Client> c = r.Connect(nullptr);
  ASSERT_TRUE(r.Pump([&] { return c->Done(); }));
  EXPECT_FALSE(c->served);
  EXPECT_EQ(r.resp.Count("/ca.crl"), 1);
}

// A client that gives up while its fetch is in progress takes the fetch with it:
// the socket has let go of the connection by the time the fetcher is told.
TEST(Fetcher, AClientThatIsDestroyedMidFetchTakesTheFetchWithIt) {
  Rig r;
  r.client_checks = true;
  r.server_identity = &fx().good;
  r.resp.answer = kPart;
  LongClocks(r);
  r.Start();
  std::unique_ptr<Client> c = r.Connect(nullptr);
  ASSERT_TRUE(r.Pump([&] { return r.State().bytes > 0; }));
  c.reset();
  EXPECT_TRUE(r.Pump([&] { return r.State().loops == 0; }, 5000));
  EXPECT_EQ(r.Counts().abandoned, 1u);
}

// ---- What goes over the wire ----------------------------------------------------------

// The first octets the responder is sent are the request's, so there is no TLS
// and no proxy's preamble in front of them.
TEST(Fetcher, ARequestIsPlainHttpWithTheAgentItWasGiven) {
  Rig r;
  r.config.user_agent = "a program/1.0 (of the test's)";
  r.Start();
  ASSERT_TRUE(r.Serve(&fx().good));
  const std::vector<std::string> heads = r.resp.Heads();
  ASSERT_EQ(heads.size(), 2u);
  EXPECT_EQ(heads[1],
      "GET /ca.crl HTTP/1.1\r\n"
      "Host: crl.test:8080\r\n"
      "User-Agent: a program/1.0 (of the test's)\r\n"
      "Accept: application/pkix-crl\r\n"
      "Connection: close\r\n\r\n")
      << "[check: fetcher-agent-given]";
}

TEST(Fetcher, AFetcherGivenNoAgentHasOneOfItsOwn) {
  Rig r;
  r.Start();
  ASSERT_TRUE(r.Serve(&fx().good));
  for (const std::string & h : r.resp.Heads()) {
    EXPECT_NE(h.find("\r\nUser-Agent: ghoti.io-certificate-fetch\r\n"),
        std::string::npos)
        << h;
  }
}

// ---- Which URLs, and which addresses -----------------------------------------------------

// A certificate often lists ldap: and https: beside the http: URL. They are
// passed over, never dialed and never an error by themselves.
TEST(Fetcher, AUrlThatIsNotHttpIsPassedOver) {
  Rig r;
  r.mode = GTLS_REVOCATION_HARD;
  r.Start();
  ASSERT_TRUE(r.Serve(&fx().mixed)) << "[check: fetch-skip-ldap]";
  EXPECT_EQ(r.reports[0].summary, GTLS_REVOCATION_CHECKED);
  EXPECT_EQ(r.resp.Count("/ca.crl"), 1);
  EXPECT_EQ(r.resp.accepted.load(), 1);
  EXPECT_EQ(r.names.lookups, 1);
}

// With no URL to try the configuration's policy decides, at once.
TEST(Fetcher, ACertificateWithNothingToFetchIsDecidedByThePolicyAtOnce) {
  for (GTLS_RevocationMode mode :
      {GTLS_REVOCATION_HARD, GTLS_REVOCATION_SOFT}) {
    Rig r;
    r.mode = mode;
    r.Start();
    const auto begin = steady_clock::now();
    EXPECT_EQ(r.Serve(&fx().ldaponly), mode == GTLS_REVOCATION_SOFT);
    EXPECT_LT(MsSince(begin), 3000 * loopback::Slower())
        << "the handshake waited on a fetch that was never made "
           "[check: fetch-ldap-only-hard]";
    EXPECT_EQ(r.resp.accepted.load(), 0);
    EXPECT_EQ(r.names.lookups, 0);
    EXPECT_EQ(r.Counts().unavailable, 1u);
    if (mode == GTLS_REVOCATION_SOFT) {
      ASSERT_EQ(r.reports.size(), 1u);
      EXPECT_EQ(r.reports[0].summary, GTLS_REVOCATION_PARTLY);
      EXPECT_EQ(r.reports[0].outcome[0].status, GCERT_OUTCOME_UNCHECKED);
    }
  }
}

// The name leads to loopback, which the zero rule does not allow.
TEST(Fetcher, ANameThatLeadsToARefusedAddressIsNotConnectedTo) {
  Rig r;
  r.mode = GTLS_REVOCATION_HARD;
  std::memset(&r.config.address_rule, 0, sizeof r.config.address_rule);
  r.Start();
  EXPECT_FALSE(r.Serve(&fx().good));
  EXPECT_EQ(r.resp.accepted.load(), 0) << "[check: fetcher-names-judged]";
  EXPECT_EQ(r.names.lookups, 2);
}

// An address in the URL is judged too, though no resolver ever sees it.
TEST(Fetcher, ARefusedAddressInAUrlIsNotConnectedTo) {
  Rig r;
  r.mode = GTLS_REVOCATION_HARD;
  std::memset(&r.config.address_rule, 0, sizeof r.config.address_rule);
  r.Start();
  EXPECT_FALSE(r.Serve(&fx().literal));
  EXPECT_EQ(r.names.lookups, 0);
  EXPECT_EQ(r.Counts().dials, 0u) << "[check: fetcher-literals-judged]";
}

struct Asked {
  int calls = 0;
  int answer = 0;
  std::string host;
  unsigned port = 0;
  std::function<void(int)> then;
  static int Fn(void * user, const char * host, size_t len, unsigned port) {
    Asked * a = static_cast<Asked *>(user);
    a->calls++;
    a->host.assign(host, len);
    a->port = port;
    if (a->then) {
      a->then(a->calls);
    }
    return a->answer;
  }
};

TEST(Fetcher, TheAllowCallbackIsAskedBeforeANameIsLookedUp) {
  for (int answer : {0, 1}) {
    Asked asked; // outlives the fetcher that calls it
    asked.answer = answer;
    Rig r;
    r.mode = GTLS_REVOCATION_HARD;
    r.config.allow = Asked::Fn;
    r.config.allow_user = &asked;
    r.Start();
    EXPECT_EQ(r.Serve(&fx().good), answer != 0);
    EXPECT_EQ(asked.calls, 2);
    EXPECT_EQ(asked.host, "crl.test");
    EXPECT_EQ(asked.port, 8080u);
    EXPECT_EQ(r.resp.accepted.load(), answer ? 2 : 0)
        << "[check: fetch-allow-wired]";
    EXPECT_EQ(r.names.lookups, answer ? 2 : 0);
  }
}

// ---- Sharing ---------------------------------------------------------------------------

TEST(Fetcher, TwoHandshakesAtOnceShareOneFetch) {
  Rig r;
  r.resp.answer = kHold;
  LongClocks(r);
  r.Start();
  std::unique_ptr<Client> a = r.Connect(&fx().good);
  std::unique_ptr<Client> b = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump([&] { return r.State().suspended == 2; }));
  ASSERT_TRUE(r.Pump([&] { return r.resp.accepted.load() >= 1; }));
  r.RunFor(100);
  EXPECT_EQ(r.State().loops, 1u) << "[check: fetch-sharing-wired]";
  EXPECT_EQ(r.resp.accepted.load(), 1);
  GCFETCH_Counts now = r.Counts();
  EXPECT_EQ(now.asked, 2u) << "[check: count-asked]";
  EXPECT_EQ(now.shared, 1u) << "[check: count-shared]";
  EXPECT_EQ(now.dials, 1u);
  EXPECT_EQ(now.answered + now.unavailable + now.abandoned, 0u);
  a.reset();
  b.reset();
  EXPECT_TRUE(r.Pump([&] { return r.State().loops == 0; }, 5000));
  now = r.Counts();
  EXPECT_EQ(now.abandoned, 2u) << "[check: count-folded-once]";
  EXPECT_EQ(now.unavailable, 0u);
}

// ---- The clocks -------------------------------------------------------------------------

TEST(Fetcher, AResponderThatNeverAnswersIsGivenUpAtTheClocks) {
  // Each URL's own clock, and then the whole wait's.
  for (bool whole : {false, true}) {
    Rig r;
    r.resp.answer = kHold;
    r.config.settings.url_ms = 200;
    r.config.settings.fetch_ms = whole ? 200 : 20000;
    r.Start();
    const auto begin = steady_clock::now();
    ASSERT_TRUE(r.Serve(&fx().good));
    EXPECT_LT(MsSince(begin), 1900 * loopback::Slower())
        << "[check: fetch-bounds-wired]";
    EXPECT_EQ(r.reports[0].summary, GTLS_REVOCATION_PARTLY);
    const GCFETCH_Counts c = r.Counts();
    EXPECT_EQ(c.unavailable, 1u) << "[check: count-unavailable]";
    EXPECT_EQ(c.answered, 0u);
    EXPECT_EQ(c.fetch_timeouts, whole ? 1u : 0u) << "[check: count-clocks]";
    EXPECT_EQ(c.url_timeouts, whole ? 0u : 2u);
  }
}

// An address that answers no connect is given up at the URL's clock, and what
// the canceled dials held is freed, so that the loop's record goes.
TEST(Fetcher, AnAddressThatAnswersNoConnectEndsAtTheUrlsClock) {
  responder::Blackhole hole;
  ASSERT_TRUE(hole.Start());
  Rig r;
  r.names.port = hole.port;
  r.config.settings.url_ms = 300;
  r.config.settings.fetch_ms = 3000;
  r.Start();
  const auto begin = steady_clock::now();
  EXPECT_TRUE(r.Serve(&fx().good));
  // Two URLs, each cut at its own clock.
  EXPECT_LT(MsSince(begin), 2500 * loopback::Slower());
  EXPECT_EQ(r.reports[0].summary, GTLS_REVOCATION_PARTLY);
  EXPECT_TRUE(r.Pump([&] { return r.State().loops == 0; }, 5000));
}

// A dial is ended by the clock of the fetch that began it, whoever has joined it
// since. Two URLs that answer no connect, and a second handshake that joins half
// way through the first: both go on to the next URL together. A dial left to the
// joiner's clock would hold the second handshake its own offset longer on each.
TEST(Fetcher, ADialIsEndedByTheClockOfTheFetchThatMadeIt) {
  responder::Blackhole hole;
  ASSERT_TRUE(hole.Start());
  const int url_ms = 800 * loopback::Slower();
  const int join_ms = 400 * loopback::Slower();
  Rig r;
  r.names.port = hole.port;
  r.config.settings.url_ms = static_cast<uint32_t>(url_ms);
  r.config.settings.fetch_ms = static_cast<uint32_t>(10 * url_ms);
  r.Start();
  std::unique_ptr<Client> a = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump([&] { return r.Counts().dials >= 1; }));
  const auto begin = steady_clock::now();
  while (MsSince(begin) < join_ms) {
    (void)gcu_loop_run_once(r.loops[0], 1);
  }
  std::unique_ptr<Client> b = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump([&] { return a->Done() && b->Done(); }));
  EXPECT_TRUE(a->served);
  EXPECT_TRUE(b->served);
  // 2 * url_ms from the first dial; the joiner's clocks would make it join_ms
  // more, and the bound is half way between.
  EXPECT_LT(MsSince(begin), 2 * url_ms + join_ms / 2)
      << "[check: fetch-dial-unbounded]";
}

// ---- New settings while it runs -----------------------------------------------------------

TEST(Fetcher, NewClocksApplyToTheNextHandshakeAndNotToOneThatWaits) {
  Rig r;
  r.resp.answer = kHold;
  r.config.settings.url_ms = 4000;
  r.config.settings.fetch_ms = 4000;
  r.Start();
  const auto first_begin = steady_clock::now();
  std::unique_ptr<Client> first = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump([&] { return r.resp.accepted.load() >= 1; }));
  GCFETCH_Settings now = r.config.settings;
  now.url_ms = 200;
  now.fetch_ms = 400;
  ASSERT_EQ(gcfetch_configure(r.fetcher, &now), GCFETCH_OK);
  const auto begin = steady_clock::now();
  std::unique_ptr<Client> second = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump([&] { return second->Done(); }));
  EXPECT_TRUE(second->served);
  EXPECT_LT(MsSince(begin), 2000 * loopback::Slower())
      << "[check: configure-clocks]";
  EXPECT_FALSE(first->Done());
  ASSERT_TRUE(r.Pump([&] { return first->Done(); }));
  EXPECT_GE(MsSince(first_begin), 3900);
}

// The dialer was made, and the loop's record with it, under a shorter clock than
// the lookup of the second handshake takes.
TEST(Fetcher, ANewUrlClockIsTheDialsToo) {
  Rig r;
  r.resp.answer = [&](const std::string & line) {
    return r.resp.Lines().size() == 1 ? std::string("\x01hold")
                                      : Rig::Answer(line);
  };
  r.config.settings.url_ms = 1000;
  r.config.settings.fetch_ms = 12000;
  r.Start();
  // Its one http: URL is held until the clock it was given ends.
  std::unique_ptr<Client> first = r.Connect(&fx().mixed);
  ASSERT_TRUE(r.Pump([&] { return r.resp.accepted.load() >= 1; }));
  GCFETCH_Settings now = r.config.settings;
  now.url_ms = 8000;
  ASSERT_EQ(gcfetch_configure(r.fetcher, &now), GCFETCH_OK);
  // Longer than the dial had, and within what it has now.
  r.names.delay_ms = 1500;
  std::unique_ptr<Client> second = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump([&] { return first->Done() && second->Done(); }));
  ASSERT_EQ(r.reports.size(), 2u);
  EXPECT_EQ(r.reports[0].summary, GTLS_REVOCATION_PARTLY);
  EXPECT_EQ(r.reports[1].summary, GTLS_REVOCATION_CHECKED)
      << "[check: configure-dial-clock]";
}

TEST(Fetcher, ANewByteCapAppliesAtOnce) {
  Rig r;
  const GCFETCH_Settings usual = r.config.settings;
  // Less than the list; the cap on one list may not pass the cap on them all.
  r.config.settings.max_crl_bytes = 64;
  r.config.settings.max_bytes_in_flight = 64;
  r.Start();
  ASSERT_TRUE(r.Serve(&fx().good));
  ASSERT_EQ(gcfetch_configure(r.fetcher, &usual), GCFETCH_OK);
  ASSERT_TRUE(r.Serve(&fx().good));
  ASSERT_EQ(r.reports.size(), 2u);
  EXPECT_EQ(r.reports[0].summary, GTLS_REVOCATION_PARTLY);
  EXPECT_EQ(r.reports[1].summary, GTLS_REVOCATION_CHECKED)
      << "[check: configure-byte-cap]";
}

TEST(Fetcher, SettingsThatAreRefusedChangeNothing) {
  Rig r;
  r.Start();
  GCFETCH_Settings bad = r.config.settings;
  bad.max_bytes_in_flight = 0;
  EXPECT_EQ(gcfetch_configure(r.fetcher, &bad), GCFETCH_ERR_INVALID);
  EXPECT_EQ(gcfetch_configure(r.fetcher, nullptr), GCFETCH_ERR_INVALID);
  EXPECT_EQ(gcfetch_configure(nullptr, &r.config.settings),
      GCFETCH_ERR_INVALID);
  ASSERT_TRUE(r.Serve(&fx().good));
  EXPECT_EQ(r.reports[0].summary, GTLS_REVOCATION_CHECKED)
      << "[check: configure-validates]";
}

// ---- A connection that ends while it waits --------------------------------------------------

// Two loops run by one thread: "the loop this thread last began a fetch on" is
// the wrong one for every connection but the last. Each of several is held in a
// fetch the responder never answers, and leaves: each must be found, on its own
// loop, long before the clocks would end it.
TEST(Fetcher, AConnectionThatEndsIsFoundOnItsOwnLoop) {
  Rig r;
  r.loop_count = 2;
  r.resp.answer = kHold;
  LongClocks(r);
  r.Start();
  std::vector<std::unique_ptr<Client>> clients;
  for (size_t i = 0; i < 8; i++) {
    clients.push_back(r.Connect(&fx().good, i % 2));
  }
  ASSERT_TRUE(r.Pump([&] { return r.State().suspended == 8; }));
  // The test means nothing unless both loops hold some of them.
  ASSERT_EQ(r.State().loops, 2u) << "every connection ran on one loop";
  clients.clear();
  EXPECT_TRUE(r.Pump([&] { return r.State().suspended == 0; }, 5000))
      << r.State().suspended
      << " waits outlived their connections [check: fetch-cancel-own-loop]";
  EXPECT_EQ(r.Counts().abandoned, 8u);
  r.Finish("after eight left");
}

TEST(Fetcher, AConnectionThatEndsMidDialTakesTheDialWithIt) {
  responder::Blackhole hole;
  ASSERT_TRUE(hole.Start());
  Rig r;
  r.names.port = hole.port;
  LongClocks(r);
  r.Start();
  std::unique_ptr<Client> c = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump(
      [&] { return r.State().suspended == 1 && r.State().dials == 1; }));
  c.reset();
  EXPECT_TRUE(r.Pump([&] { return r.State().loops == 0; }, 5000))
      << "the fetch outlived its last waiter "
         "[check: fetch-close-cancels-dial]";
  r.Finish("[check: fetch-cancel-reaches-core]");
}

TEST(Fetcher, AConnectionThatEndsMidAnswerClosesTheFetchsConnection) {
  Rig r;
  r.resp.answer = kPart;
  LongClocks(r);
  r.Start();
  std::unique_ptr<Client> c = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump([&] { return r.State().bytes > 0; }));
  c.reset();
  EXPECT_TRUE(r.Pump([&] { return r.resp.peer_closed.load() >= 1; }, 5000))
      << "[check: fetch-cancel-closes-connection]";
  EXPECT_TRUE(r.Pump([&] { return r.State().loops == 0; }, 5000));
  EXPECT_EQ(r.State().bytes, 0u);
}

// The server is stopped with a handshake waiting, and holds nothing afterwards.
TEST(Fetcher, AServerStoppedMidFetchLeavesNothingHeld) {
  Rig r;
  r.resp.answer = kPart;
  LongClocks(r);
  r.Start();
  std::unique_ptr<Client> c = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump([&] { return r.State().bytes > 0; }));
  r.Finish("after a stop");
}

// ---- The bounds ----------------------------------------------------------------------------

// The budget is pressed while a fetch is asked for: it waits, and is tried again
// soon after the budget has room, though the loop's timer was set for another
// handshake's clock 20 s away.
TEST(Fetcher, APressedBudgetHoldsAFetchUntilThereIsRoom) {
  Asked asked;
  asked.answer = 1;
  Rig r;
  int ocsp = 0; // read and written on the responder's threads, one at a time
  std::mutex lock;
  r.resp.answer = [&](const std::string & line) {
    std::lock_guard<std::mutex> g(lock);
    if (line.find("/ca.crl") == std::string::npos && ocsp++ == 0) {
      return std::string("\x01hold");
    }
    return Rig::Answer(line);
  };
  LongClocks(r);
  // A budget of 4 MiB pressed at a thousandth is pressed by the connections'
  // own buffers.
  r.budget_bytes = 4u << 20;
  asked.then = [&](int n) {
    if (n == 2) {
      (void)gnio_budget_set_pressure(r.budget, 1);
    }
  };
  r.config.allow = Asked::Fn;
  r.config.allow_user = &asked;
  r.Start();
  std::unique_ptr<Client> held = r.Connect(&fx().revoked);
  ASSERT_TRUE(r.Pump([&] { return r.resp.accepted.load() >= 1; }));
  std::unique_ptr<Client> c = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump([&] { return asked.calls >= 2; }));
  r.RunFor(300);
  // A fetch that did not wait has no dial to be had, and ends unanswered.
  EXPECT_FALSE(c->Done()) << "[check: fetch-pressed-held]";
  EXPECT_EQ(r.resp.accepted.load(), 1);
  (void)gnio_budget_set_pressure(r.budget, GNIO_BUDGET_PRESSURE_DEFAULT);
  EXPECT_TRUE(r.Pump([&] { return c->Done(); }, 8000))
      << "[check: fetch-timer-rearmed]";
  EXPECT_TRUE(c->served);
}

// Two answers that each fit the bound alone do not both fit, though each is
// fetched by a loop of its own.
TEST(Fetcher, TheBoundOnAnswerBytesHoldsAcrossLoops) {
  Rig r;
  r.loop_count = 2;
  r.resp.answer = [](const std::string &) {
    return std::string("HTTP/1.1 200 OK\r\nContent-Length: 1400\r\n\r\n"
                       "partial\x01hold");
  };
  LongClocks(r);
  // One answer's buffer (1 KiB to start) fits; two do not.
  r.config.settings.max_bytes_in_flight = 1500;
  r.config.settings.max_crl_bytes = 1500;
  r.Start();
  // Rounds of two, until a round puts them on two loops.
  bool two_loops = false;
  size_t peak = 0;
  for (int round = 0; round < 20 && !two_loops; round++) {
    std::unique_ptr<Client> a = r.Connect(&fx().good, 0);
    std::unique_ptr<Client> b = r.Connect(&fx().revoked, 1);
    ASSERT_TRUE(r.Pump([&] { return r.State().suspended == 2; }));
    (void)r.Pump([&] {
      const GCFETCH_FetcherState st = r.State();
      peak = std::max(peak, st.bytes);
      two_loops = two_loops || st.loops == 2;
      return false;
    }, 400);
    a.reset();
    b.reset();
    ASSERT_TRUE(r.Pump([&] { return r.State().suspended == 0; }, 5000));
  }
  EXPECT_TRUE(two_loops) << "no round put the two on two loops";
  EXPECT_GT(peak, 0u);
  EXPECT_LE(peak, 1500u) << "[check: fetch-bytes-bound]";
}

// A responder that goes on after the answer is whole, and closes late: the
// answer is used once, and the rest changes nothing.
TEST(Fetcher, OctetsAfterTheAnswerAreIgnored) {
  Rig r;
  r.resp.answer = [](const std::string & line) {
    if (line.find("/ca.crl") != std::string::npos) {
      return Responder::Ok(fx().crl) +
          std::string("trailing octets that nobody asked for\x01hold");
    }
    return Rig::NotFound();
  };
  r.Start();
  ASSERT_TRUE(r.Serve(&fx().good));
  EXPECT_EQ(r.reports[0].summary, GTLS_REVOCATION_CHECKED);
  EXPECT_EQ(r.resp.Count("/ca.crl"), 1);
}

// ---- The counts -----------------------------------------------------------------------------

TEST(Fetcher, TheCountsOutliveTheLoopsRecord) {
  Rig r;
  r.Start();
  GCFETCH_Counts c = r.Counts();
  EXPECT_EQ(c.asked + c.answered + c.dials, 0u);
  ASSERT_TRUE(r.Serve(&fx().good));
  ASSERT_TRUE(r.Pump([&] { return r.State().loops == 0; }));
  c = r.Counts();
  EXPECT_EQ(c.asked, 1u);
  EXPECT_EQ(c.answered, 1u) << "[check: count-answered]";
  // The responder that answers 404, and then the list.
  EXPECT_EQ(c.dials, 2u) << "[check: count-dials]";
  EXPECT_EQ(c.unavailable, 0u);
  EXPECT_EQ(c.abandoned, 0u);
  EXPECT_EQ(c.shared, 0u);
  EXPECT_EQ(c.fetch_timeouts, 0u);
  EXPECT_EQ(c.url_timeouts, 0u);
}

TEST(Fetcher, CountsAreReadableOfNothing) {
  GCFETCH_Counts c;
  std::memset(&c, 0xFF, sizeof c);
  gcfetch_counts(nullptr, &c);
  EXPECT_EQ(c.asked, 0u);
  EXPECT_EQ(c.url_timeouts, 0u);
  gcfetch_counts(nullptr, nullptr);
}

// ---- Making one, and taking it apart -----------------------------------------------------------

struct Budget {
  GNIO_Budget * b = nullptr;
  Budget() {
    EXPECT_EQ(gnio_budget_create(nullptr, 1u << 20, &b), GNIO_OK);
  }
  ~Budget() {
    EXPECT_EQ(gnio_budget_destroy(b), GNIO_OK);
  }
};

TEST(FetcherConfig, WhatIsRefused) {
  Budget budget;
  fetchrig::Names names;
  GCFETCH_Config good;
  gcfetch_config_default(&good);
  good.budget = budget.b;
  GCFETCH_Fetcher * f = nullptr;
  EXPECT_EQ(gcfetch_create(nullptr, &f), GCFETCH_ERR_INVALID);
  EXPECT_EQ(gcfetch_create(&good, nullptr), GCFETCH_ERR_INVALID);

  const auto refused = [&](const std::function<void(GCFETCH_Config &)> & edit) {
    GCFETCH_Config c = good;
    edit(c);
    f = reinterpret_cast<GCFETCH_Fetcher *>(&budget);
    const GCFETCH_Result r = gcfetch_create(&c, &f);
    if (r == GCFETCH_OK && c.own_resolver && c.resolver->destroy == nullptr) {
      // To destroy it would call what is not there; it is left, and the budget
      // says so too.
      return false;
    }
    if (r == GCFETCH_OK) {
      EXPECT_EQ(gcfetch_destroy(f, nullptr), GCFETCH_OK);
      return false;
    }
    EXPECT_EQ(r, GCFETCH_ERR_INVALID);
    EXPECT_EQ(f, nullptr);
    return true;
  };
  EXPECT_FALSE(refused([](GCFETCH_Config &) {}));
  EXPECT_TRUE(refused([](GCFETCH_Config & c) { c.budget = nullptr; }));
  EXPECT_TRUE(refused([](GCFETCH_Config & c) { c.settings.url_ms = 0; }))
      << "[check: create-validates]";

  GNIO_Resolver r = names.Resolver();
  EXPECT_FALSE(refused([&](GCFETCH_Config & c) { c.resolver = &r; }));
  r.destroy = nullptr;
  EXPECT_FALSE(refused([&](GCFETCH_Config & c) { c.resolver = &r; }));
  EXPECT_TRUE(refused([&](GCFETCH_Config & c) {
    c.resolver = &r;
    c.own_resolver = true;
  })) << "[check: create-owned-resolver]";
  r = names.Resolver();
  r.start = nullptr;
  EXPECT_TRUE(refused([&](GCFETCH_Config & c) { c.resolver = &r; }));
  r = names.Resolver();
  r.cancel = nullptr;
  EXPECT_TRUE(refused([&](GCFETCH_Config & c) { c.resolver = &r; }));

  const std::string longest(GCFETCH_USER_AGENT_MAX, 'a');
  for (const std::string & ok :
      {std::string("a"), std::string("a b"), std::string("~!"), longest}) {
    EXPECT_FALSE(refused([&](GCFETCH_Config & c) {
      c.user_agent = ok.c_str();
    })) << ok;
  }
  for (const std::string & bad :
      {std::string(""), std::string(" a"), std::string("a "),
          std::string("a\tb"), std::string("a\r\nX: y"), std::string("a\x7f"),
          std::string("caf\xc3\xa9"), longest + "a"}) {
    EXPECT_TRUE(refused([&](GCFETCH_Config & c) {
      c.user_agent = bad.c_str();
    })) << bad << " [check: create-agent]";
  }
}

TEST(FetcherConfig, AResolverIsDestroyedOnlyByAnOwnerThatWasMade) {
  Budget budget;
  fetchrig::Names names;
  const GNIO_Resolver r = names.Resolver();
  GCFETCH_Config c;
  gcfetch_config_default(&c);
  c.budget = budget.b;
  c.resolver = &r;
  GCFETCH_Fetcher * f = nullptr;
  ASSERT_EQ(gcfetch_create(&c, &f), GCFETCH_OK);
  EXPECT_EQ(gcfetch_destroy(f, nullptr), GCFETCH_OK);
  EXPECT_EQ(names.destroyed, 0);
  c.own_resolver = true;
  c.settings.url_ms = 0;
  EXPECT_EQ(gcfetch_create(&c, &f), GCFETCH_ERR_INVALID);
  EXPECT_EQ(names.destroyed, 0);
  gcfetch_settings_default(&c.settings);
  ASSERT_EQ(gcfetch_create(&c, &f), GCFETCH_OK);
  EXPECT_EQ(gcfetch_destroy(f, nullptr), GCFETCH_OK);
  EXPECT_EQ(names.destroyed, 1) << "[check: destroy-owned-resolver]";
}

TEST(FetcherConfig, MemoryThatRunsOutInTheMakingIsReported) {
  Budget budget;
  counting_allocator::Counting mem;
  GCFETCH_Config c;
  gcfetch_config_default(&c);
  c.budget = budget.b;
  c.allocator = &mem.allocator;
  mem.fail_at = 0;
  GCFETCH_Fetcher * f = nullptr;
  EXPECT_EQ(gcfetch_create(&c, &f), GCFETCH_ERR_OOM);
  EXPECT_EQ(f, nullptr);
  mem.fail_at = -1;
  ASSERT_EQ(gcfetch_create(&c, &f), GCFETCH_OK);
  EXPECT_EQ(gcfetch_destroy(f, nullptr), GCFETCH_OK);
  EXPECT_EQ(mem.in_use.load(), 0u);
}

TEST(FetcherConfig, NothingIsAFetcherThatHasNothingToDo) {
  EXPECT_EQ(gcfetch_tls_fetcher(nullptr), nullptr);
  EXPECT_EQ(gcfetch_quiesce(nullptr), 0u);
  size_t left = 9;
  EXPECT_EQ(gcfetch_destroy(nullptr, &left), GCFETCH_OK);
  EXPECT_EQ(left, 0u);
  gcfetch_config_default(nullptr);
}

TEST(Fetcher, OneWithWorkIsNotDestroyedAndGoesOn) {
  Rig r;
  std::atomic<bool> hold{true};
  r.resp.answer = [&](const std::string & line) {
    while (hold.load() && !r.resp.stop.load()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return Rig::Answer(line);
  };
  LongClocks(r);
  r.Start();
  std::unique_ptr<Client> c = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump([&] { return r.resp.accepted.load() >= 1; }));
  size_t left = 0;
  EXPECT_EQ(gcfetch_destroy(r.fetcher, &left), GCFETCH_ERR_REFUSED)
      << "[check: destroy-refused]";
  EXPECT_GE(left, 1u);
  EXPECT_GE(gcfetch_quiesce(r.fetcher), 1u);
  hold = false;
  ASSERT_TRUE(r.Pump([&] { return c->Done(); }));
  EXPECT_TRUE(c->served);
}

// An owner that waits for its budget to be empty finds it so, and the fetcher
// goes on being of use.
TEST(Fetcher, AnIdleOneGivesBackWhatItHeldAndCanBeUsedAgain) {
  Rig r;
  r.Start();
  ASSERT_TRUE(r.Serve(&fx().good));
  ASSERT_TRUE(r.Pump([&] { return gcfetch_quiesce(r.fetcher) == 0; }));
  EXPECT_EQ(r.State().dials, 0u);
  ASSERT_TRUE(r.Serve(&fx().good));
  EXPECT_EQ(r.reports[1].summary, GTLS_REVOCATION_CHECKED);
}

// A fetcher may be destroyed once no loop has a record, so a record is counted
// until its memory has been given back: seen from the free itself.
TEST(Fetcher, ALoopsRecordIsCountedUntilItIsFreed) {
  static struct Hook {
    std::atomic<GCFETCH_Fetcher *> fetcher{nullptr};
    std::atomic<uintptr_t> record{0};
    std::atomic<bool> none_left{false};
    bool freed = false;
    bool early = false;
    std::thread other;
  } hook;
  GNIO_Allocator a = *gnio_allocator_default();
  a.free_fn = [](void * ctx, void * p) {
    // The budget keeps a few octets ahead of what it hands out.
    const uintptr_t record = hook.record;
    if (record != 0 && p != nullptr &&
        record - reinterpret_cast<uintptr_t>(p) < 64) {
      hook.record = 0;
      hook.other = std::thread([] {
        hook.none_left = gcfetch_state(hook.fetcher).loops == 0;
      });
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
      hook.early = hook.none_left;
      hook.freed = true;
    }
    gnio_allocator_default()->free_fn(ctx, p);
  };
  Rig r;
  r.memory = &a;
  r.Start();
  hook.fetcher = r.fetcher;
  std::unique_ptr<Client> c = r.Connect(&fx().good);
  ASSERT_TRUE(r.Pump([&] { return r.State().a_loop != nullptr; }));
  hook.record = reinterpret_cast<uintptr_t>(r.State().a_loop);
  ASSERT_TRUE(r.Pump([&] { return hook.freed; }));
  hook.other.join();
  EXPECT_FALSE(hook.early) << "[check: revocation-freed-counted]";
}

// What is on no loop has nothing fetched for it.
TEST(Fetcher, NothingIsBegunOnNoLoop) {
  Rig r;
  r.Start();
  const GNIO_TlsFetcher * f = gcfetch_tls_fetcher(r.fetcher);
  ASSERT_NE(f, nullptr);
  f->start(f->ctx, nullptr, nullptr);
  f->cancel(f->ctx, nullptr, nullptr);
  EXPECT_EQ(r.State().loops, 0u);
}

// ---- Memory that runs out ---------------------------------------------------------------------

// Every allocation of a handshake that fetches is refused in turn, once each and
// now and then from one on. The client is let in or not; in every case nothing
// hangs, nothing is left held, and every block that was given out came back.
TEST(Fetcher, MemoryRefusedAtEveryPointLeavesNothingHeld) {
  size_t window = 0;
  int served = 0, refused = 0;
  int unmade = 0; // questions that ended with nothing dialed
  int unanswered = 0;
  for (long n = -1; n < 4000; n++) {
    for (int sticky = 0; sticky < (n < 0 ? 1 : 2); sticky++) {
      if (sticky && n % 5 != 0) {
        continue;
      }
      counting_allocator::Counting mem;
      {
        Rig r;
        r.memory = &mem.allocator;
        r.memory_may_fail = true;
        r.config.settings.url_ms = 1000;
        r.config.settings.fetch_ms = 2000;
        r.Start();
        ASSERT_NE(r.fetcher, nullptr);
        const size_t base = mem.allocations.load();
        if (n >= 0) {
          mem.sticky = sticky != 0;
          mem.fail_at = static_cast<long>(base) + n;
        }
        SCOPED_TRACE("allocation " + std::to_string(n) + " sticky " +
            std::to_string(sticky));
        if (r.Serve(&fx().good)) {
          served++;
        } else {
          refused++;
        }
        if (n < 0) {
          EXPECT_EQ(served, 1) << "the control is let in";
          window = mem.allocations.load() - base;
          EXPECT_GT(window, 10u);
        }
        mem.fail_at = -1;
        mem.sticky = false;
        const GCFETCH_Counts c = r.Counts();
        EXPECT_EQ(c.asked, c.answered + c.unavailable + c.abandoned)
            << "allocation " << n << " sticky " << sticky;
        // Asked for and not to be had, though there may have been no memory to
        // make a record of the asking.
        for (const GTLS_RevocationReport & report : r.reports) {
          if (report.outcome[0].fetched == GTLS_FETCH_UNAVAILABLE) {
            EXPECT_EQ(c.unavailable, 1u)
                << "allocation " << n << " [check: revocation-unmade-counted]";
            unmade += c.dials == 0;
          }
        }
        unanswered += r.unanswered;
        r.Finish();
      }
      EXPECT_EQ(mem.allocations.load(), mem.frees.load())
          << "allocation " << n << " sticky " << sticky
          << " [check: fetch-oom-nothing-held]";
      if (HasFailure()) {
        return; // the rest would each wait out the same fault
      }
      if (n >= 0 && static_cast<size_t>(n) > window + 20) {
        n = 4000;
      }
    }
  }
  EXPECT_GT(refused, 0) << "no refusal reached a handshake";
  EXPECT_GT(unanswered, 0) << "no refusal reached the answer";
  EXPECT_GT(unmade, 0) << "no refusal kept a fetch from being begun";
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
