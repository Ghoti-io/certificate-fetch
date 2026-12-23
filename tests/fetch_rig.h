/**
 * @file
 *
 * The fetcher over real connections: a `net` listener and a `net` dialer that
 * speak TLS to each other, one of them checking the other's certificate with a
 * fetcher, and a responder of the test's that the certificates' URLs lead to.
 *
 * Every loop is run by the test's own thread, so which connection is on which
 * loop is not left to threads, and what a fetcher holds can be read between two
 * turns.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GCFETCH_TESTS_FETCH_RIG_H
#define GHOTI_IO_GCFETCH_TESTS_FETCH_RIG_H

#include "responder.h"

#include "../src/fetcher_internal.h"

#include <gtest/gtest.h>

#include <ghoti.io/certificate-fetch/certificate-fetch.h>

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/trust.h>
#include <ghoti.io/net/net.h>
#include <ghoti.io/tls/tls.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace fetchrig {

inline std::vector<uint8_t> Load(const std::string & name) {
  std::ifstream f("tests/data/revocation/" + name, std::ios::binary);
  EXPECT_TRUE(f.good()) << "missing fixture tests/data/revocation/" << name;
  return std::vector<uint8_t>(std::istreambuf_iterator<char>(f),
      std::istreambuf_iterator<char>());
}

inline std::string Text(const std::vector<uint8_t> & v) {
  return std::string(v.begin(), v.end());
}

// One certificate and its key.
struct Identity {
  std::vector<uint8_t> der;
  GCERT_Key * key = nullptr;
  const void * chain[1];
  size_t lens[1];
  explicit Identity(const std::string & name) : der(Load(name + ".der")) {
    std::vector<uint8_t> pkcs8 = Load(name + ".pkcs8");
    EXPECT_EQ(gcert_key_from_pkcs8(nullptr, pkcs8.data(), pkcs8.size(), &key),
        GCERT_OK);
    chain[0] = der.data();
    lens[0] = der.size();
  }
  ~Identity() {
    gcert_key_free(key);
  }
  Identity(const Identity &) = delete;
  Identity & operator=(const Identity &) = delete;
};

// tools/make-revocation-fixtures.sh says what each of them names.
struct Fixtures {
  Identity plain{"plain"};
  Identity good{"good"};
  Identity revoked{"revoked"};
  Identity ocsp{"ocsp"};
  Identity mixed{"mixed"};
  Identity ldaponly{"ldaponly"};
  Identity literal{"literal"};
  std::string crl = Text(Load("ca.crl"));
  std::string ocsp_answer = Text(Load("ocsp.resp"));
  std::vector<uint8_t> ca = Load("ca.der");
  GCERT_TrustStore * trust = nullptr;
  Fixtures() {
    EXPECT_EQ(gcert_trust_new(nullptr, nullptr, &trust), GCERT_OK);
    EXPECT_EQ(gcert_trust_add_der(trust, ca.data(), ca.size()), GCERT_OK);
  }
  ~Fixtures() {
    gcert_trust_free(trust);
  }
};

inline Fixtures & fx() {
  static Fixtures f;
  return f;
}

// ---- The names --------------------------------------------------------------------

// Answers crl.test and ocsp.test with `address`, at a port of the test's in place
// of the one asked for, after `delay_ms` on the loop.
struct Names {
  struct Waiting {
    Names * names;
    GNIO_Lookup * lookup;
    GCU_Loop * loop;
    GCU_Loop_Op op;
    std::string name;
  };
  uint16_t port = 0;
  int delay_ms = 0;
  std::string address = "127.0.0.1";
  int lookups = 0;
  int destroyed = 0;
  std::vector<std::string> asked;
  std::map<GNIO_Lookup *, Waiting *> waiting;

  void Answer(GNIO_Lookup * lookup, const std::string & name) const {
    GCU_Socket_Address a;
    EXPECT_EQ(gcu_socket_address_parse(&a, address.c_str(), port),
        GCU_SOCKET_OK);
    const bool known = name == "crl.test" || name == "ocsp.test";
    GNIO_ResolveAnswer none;
    std::memset(&none, 0, sizeof none);
    none.family = a.family == GCU_SOCKET_IPV4 ? GCU_SOCKET_IPV6
                                              : GCU_SOCKET_IPV4;
    none.status = GNIO_RESOLVE_NOT_FOUND;
    gnio_lookup_deliver(lookup, &none);
    GNIO_ResolveAnswer some;
    std::memset(&some, 0, sizeof some);
    some.family = a.family;
    some.status = known ? GNIO_RESOLVE_OK : GNIO_RESOLVE_NOT_FOUND;
    some.addresses = known ? &a : nullptr;
    some.count = known ? 1 : 0;
    some.final = true;
    gnio_lookup_deliver(lookup, &some);
  }

  GNIO_Resolver Resolver() {
    GNIO_Resolver r;
    r.ctx = this;
    r.start = [](void * ctx, GNIO_Lookup * lookup, GCU_Loop * loop,
                  const char * name, size_t len, uint16_t) {
      Names * n = static_cast<Names *>(ctx);
      n->lookups++;
      n->asked.emplace_back(name, len);
      if (n->delay_ms == 0) {
        n->Answer(lookup, std::string(name, len));
        return GNIO_OK;
      }
      Waiting * w = new Waiting{n, lookup, loop, {}, std::string(name, len)};
      n->waiting[lookup] = w;
      gcu_loop_op_init(&w->op, [](GCU_Loop_Op *, void * u) {
        std::unique_ptr<Waiting> done(static_cast<Waiting *>(u));
        if (done->lookup != nullptr) {
          done->names->waiting.erase(done->lookup);
          done->names->Answer(done->lookup, done->name);
        }
      }, w);
      EXPECT_EQ(gcu_loop_timer_start(loop, &w->op,
                    static_cast<uint64_t>(n->delay_ms)),
          GCU_LOOP_OK);
      return GNIO_OK;
    };
    r.cancel = [](void * ctx, GNIO_Lookup * lookup) {
      Names * n = static_cast<Names *>(ctx);
      auto it = n->waiting.find(lookup);
      if (it != n->waiting.end()) {
        Waiting * w = it->second;
        n->waiting.erase(it);
        w->lookup = nullptr;
        (void)gcu_loop_timer_cancel(w->loop, &w->op);
      }
    };
    r.destroy = [](void * ctx) { static_cast<Names *>(ctx)->destroyed++; };
    return r;
  }
};

// ---- The two ends -----------------------------------------------------------------

struct Trust {
  GNIO_TlsRef * ref = nullptr;
  Trust() {
    EXPECT_EQ(gnio_tls_ref_create(nullptr, fx().trust, [](void *, void *) {},
                  nullptr, &ref),
        GNIO_OK);
  }
  ~Trust() {
    (void)gnio_tls_ref_release(ref);
  }
};

struct Rig;

// A client: says "hello" once its handshake is done, and is `served` when the
// server answers, which under TLS 1.3 is the first a client hears of having been
// let in.
struct Client {
  Rig * rig = nullptr;
  Trust trust;
  GTLS_ContextConfig config;
  GNIO_TlsEndpoint * endpoint = nullptr;
  GNIO_Conn * conn = nullptr;
  GNIO_Dial * dial = nullptr;
  bool open = false;   // the handshake is done, as the client sees it
  bool served = false;
  bool ended = false;
  GTLS_RevocationReport report{};
  ~Client() {
    Leave();
    size_t held = 0;
    EXPECT_EQ(gnio_tls_endpoint_destroy(endpoint, &held), GNIO_OK) << held;
  }
  bool Done() const {
    return served || ended;
  }
  // Goes away at once, whatever is in progress.
  void Leave() {
    if (dial != nullptr) {
      GNIO_Dial * d = dial;
      dial = nullptr;
      (void)gnio_dial_cancel(d);
    }
    if (conn != nullptr) {
      GNIO_Conn * c = conn;
      conn = nullptr;
      gnio_conn_destroy(c);
    }
  }
};

struct Rig {
  // Changed before Start().
  GCFETCH_Config config;
  GTLS_RevocationMode mode = GTLS_REVOCATION_SOFT;
  size_t loop_count = 1;
  const GNIO_Allocator * memory = nullptr; // the server's and the fetcher's
  uint64_t budget_bytes = 0;               // 0: the default
  // The client checks the server's certificate, and not the server the client's.
  bool client_checks = false;
  const Identity * server_identity = &fx().plain;
  bool memory_may_fail = false;

  responder::Responder resp;
  Names names;
  GCFETCH_Fetcher * fetcher = nullptr;
  std::vector<GCU_Loop *> loops;
  std::vector<GNIO_Loop *> handles;
  GNIO_Server * server = nullptr;
  GNIO_Budget * budget = nullptr; // the server's
  Trust trust;
  GTLS_ContextConfig tls;
  GTLS_Identity identity;
  GNIO_TlsEndpoint * endpoint = nullptr;
  GNIO_Dialer * dialer = nullptr;
  uint16_t port = 0;
  int refused = 0; // connections whose handshake the server did not finish
  int unanswered = 0; // let in, and no memory for the answer
  std::vector<GTLS_RevocationReport> reports; // one for each let in

  static std::string NotFound() {
    return "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
           "Connection: close\r\n\r\n";
  }
  // The list, an OCSP responder that knows one certificate only by name, or 404.
  static std::string Answer(const std::string & line) {
    return line.find("/ca.crl") != std::string::npos
        ? responder::Responder::Ok(fx().crl)
        : NotFound();
  }

  Rig() {
    gcfetch_config_default(&config);
    config.address_rule.allow = GNIO_ADDRESS_LOOPBACK;
    resp.answer = Answer;
  }

  void Start() {
    ASSERT_TRUE(resp.Start());
    if (names.port == 0) {
      names.port = resp.port;
    }
    GNIO_ServerConfig sc;
    gnio_server_config_default(&sc);
    sc.timeouts.handshake_ms = 60000;
    sc.allocator = memory;
    if (budget_bytes != 0) {
      sc.limits.budget_bytes = budget_bytes;
    }
    ASSERT_EQ(gnio_server_create(&sc, &server), GNIO_OK);
    budget = gnio_server_budget(server);
    for (size_t i = 0; i < loop_count; i++) {
      GCU_Loop * l = nullptr;
      GNIO_Loop * h = nullptr;
      ASSERT_EQ(gcu_loop_create(&l, nullptr), GCU_LOOP_OK);
      ASSERT_EQ(gnio_server_attach_loop(server, l, &h), GNIO_OK);
      loops.push_back(l);
      handles.push_back(h);
    }
    const GNIO_Resolver r = names.Resolver();
    config.resolver = &r;
    config.budget = budget;
    config.allocator = memory;
    ASSERT_EQ(gcfetch_create(&config, &fetcher), GCFETCH_OK);
    config.resolver = nullptr;

    gtls_context_config_default(&tls);
    std::memset(&identity, 0, sizeof identity);
    identity.chain = server_identity->chain;
    identity.chain_lens = server_identity->lens;
    identity.chain_count = 1;
    identity.key = server_identity->key;
    tls.identities = &identity;
    tls.identity_count = 1;
    GNIO_TlsSettings ts;
    gnio_tls_settings_default(&ts);
    ts.config = &tls;
    if (!client_checks) {
      tls.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
      tls.revocation_mode = mode;
      tls.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
      ts.trust = trust.ref;
      ts.fetcher = gcfetch_tls_fetcher(fetcher);
    }
    GNIO_TlsEndpointConfig ec;
    std::memset(&ec, 0, sizeof ec);
    ec.role = GTLS_ROLE_SERVER;
    ec.settings = &ts;
    ec.allocator = gnio_budget_allocator(budget);
    ASSERT_EQ(gnio_tls_endpoint_create(&ec, &endpoint), GNIO_OK);

    GNIO_ListenerConfig lc;
    std::memset(&lc, 0, sizeof lc);
    lc.ctx = this;
    lc.tls = endpoint;
    lc.on_accept = [](void * ctx, const GNIO_ConnInfo *, GNIO_ConnHandler * h,
                       void ** out) {
      struct Conn {
        Rig * rig;
        bool open;
      };
      *out = new Conn{static_cast<Rig *>(ctx), false};
      h->on_open = [](GNIO_Conn * c, void * u) {
        Conn * k = static_cast<Conn *>(u);
        k->open = true;
        GTLS_RevocationReport r;
        std::memset(&r, 0, sizeof r);
        EXPECT_EQ(gnio_conn_tls_revocation(c, &r), GTLS_OK);
        k->rig->reports.push_back(r);
      };
      h->on_data = [](GNIO_Conn * c, void * u, const uint8_t *, size_t) {
        const GNIO_Result r =
            gnio_conn_write(c, reinterpret_cast<const uint8_t *>("ok"), 2);
        if (r != GNIO_OK) {
          // No answer is coming, so the client is not left to wait for one.
          Rig * rig = static_cast<Conn *>(u)->rig;
          EXPECT_TRUE(rig->memory_may_fail) << r;
          rig->unanswered++;
          (void)gnio_conn_close(c, GNIO_END_LOCAL);
        }
      };
      h->on_read_eof = [](GNIO_Conn * c, void *) {
        (void)gnio_conn_close(c, GNIO_END_LOCAL);
      };
      h->on_end = [](GNIO_Conn *, void * u, GNIO_EndReason) {
        Conn * k = static_cast<Conn *>(u);
        if (!k->open) {
          k->rig->refused++;
        }
        delete k;
      };
      return GNIO_OK;
    };
    GCU_Socket_Address a;
    ASSERT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, 0),
        GCU_SOCKET_OK);
    GNIO_Listener * listener = nullptr;
    ASSERT_EQ(gnio_server_listen(server, &a, &lc, &listener), GNIO_OK);
    ASSERT_EQ(gnio_listener_address(listener, &a), GNIO_OK);
    port = a.port;

    GNIO_DialerConfig dc;
    gnio_dialer_config_default(&dc);
    dc.timeouts.handshake_ms = 60000;
    ASSERT_EQ(gnio_dialer_create(&dc, &dialer), GNIO_OK);
  }

  // Begins a connection on the loop @p on; it goes on as the loops are run.
  // With `client_checks` @p id is not read.
  std::unique_ptr<Client> Connect(const Identity * id, size_t on = 0) {
    std::unique_ptr<Client> c(new Client);
    c->rig = this;
    gtls_context_config_default(&c->config);
    GNIO_TlsSettings ts;
    gnio_tls_settings_default(&ts);
    ts.config = &c->config;
    ts.trust = c->trust.ref;
    if (client_checks) {
      c->config.revocation_mode = mode;
      c->config.revocation_fetch = GTLS_REVOCATION_FETCH_ON;
      ts.fetcher = gcfetch_tls_fetcher(fetcher);
    } else {
      c->config.chain = id->chain;
      c->config.chain_lens = id->lens;
      c->config.chain_count = 1;
      c->config.key = id->key;
    }
    GNIO_TlsEndpointConfig ec;
    std::memset(&ec, 0, sizeof ec);
    ec.role = GTLS_ROLE_CLIENT;
    ec.settings = &ts;
    EXPECT_EQ(gnio_tls_endpoint_create(&ec, &c->endpoint), GNIO_OK);
    GNIO_DialOptions o;
    std::memset(&o, 0, sizeof o);
    o.tls = c->endpoint;
    o.tls_host = "toy.test";
    o.tls_host_len = 8;
    o.ctx = c.get();
    o.user = c.get();
    o.handler.on_open = [](GNIO_Conn * k, void * u) {
      Client * self = static_cast<Client *>(u);
      self->open = true;
      EXPECT_EQ(gnio_conn_tls_revocation(k, &self->report), GTLS_OK);
      (void)gnio_conn_write(k, reinterpret_cast<const uint8_t *>("hello"), 5);
    };
    o.handler.on_data = [](GNIO_Conn *, void * u, const uint8_t *, size_t) {
      static_cast<Client *>(u)->served = true;
    };
    o.handler.on_end = [](GNIO_Conn *, void * u, GNIO_EndReason) {
      static_cast<Client *>(u)->ended = true;
    };
    o.on_dialed = [](void * u, GNIO_Dial *, GNIO_Result result, GNIO_Conn * k,
                      const GNIO_DialReport *) {
      Client * self = static_cast<Client *>(u);
      self->dial = nullptr;
      self->conn = k;
      if (result != GNIO_OK) {
        self->ended = true;
      }
    };
    GCU_Socket_Address a;
    EXPECT_EQ(gcu_socket_address_loopback(&a, GCU_SOCKET_IPV4, port),
        GCU_SOCKET_OK);
    GNIO_Dial * d = nullptr;
    EXPECT_EQ(gnio_dial_address(dialer, loops[on], &a, 1, &o, &d), GNIO_OK);
    if (!c->Done() && c->conn == nullptr) {
      c->dial = d;
    }
    return c;
  }

  // One connection, to its end or its answer: whether it was let in.
  bool Serve(const Identity * id = nullptr) {
    std::unique_ptr<Client> c = Connect(id);
    EXPECT_TRUE(Pump([&] { return c->Done(); }));
    return c->served;
  }

  // Runs the loops until @p done holds, or @p ms have passed.
  bool Pump(const std::function<bool()> & done, int ms = 20000) {
    const auto end = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(ms * loopback::Slower());
    while (!done()) {
      if (std::chrono::steady_clock::now() > end) {
        return false;
      }
      for (GCU_Loop * l : loops) {
        (void)gcu_loop_run_once(l, 1);
      }
    }
    return true;
  }
  void RunFor(int ms) {
    (void)Pump([] { return false; }, ms);
  }

  GCFETCH_FetcherState State() const {
    return gcfetch_state(fetcher);
  }
  GCFETCH_Counts Counts() const {
    GCFETCH_Counts c;
    gcfetch_counts(fetcher, &c);
    return c;
  }

  // Ends everything in the order an application does, and says what would not
  // end: @p what is a tag of the test's for that. A second call does nothing.
  void Finish(const std::string & what = "") {
    if (server == nullptr) {
      return;
    }
    if (dialer != nullptr) {
      EXPECT_TRUE(Pump([&] { return gnio_dialer_outstanding(dialer) == 0; }));
      EXPECT_EQ(gnio_dialer_destroy(dialer, nullptr), GNIO_OK);
      dialer = nullptr;
    }
    EXPECT_EQ(gnio_server_stop(server, 0), GNIO_OK);
    if (fetcher != nullptr) {
      const bool idle =
          Pump([&] { return gcfetch_quiesce(fetcher) == 0; }, 10000);
      EXPECT_TRUE(idle) << "the fetcher's work did not end " << what;
      if (!idle) {
        // Left standing, so that the report is the failure and not a crash in
        // the teardown.
        server = nullptr;
        loops.clear();
        return;
      }
      const GCFETCH_FetcherState st = State();
      EXPECT_EQ(st.bytes, 0u) << what;
      EXPECT_EQ(st.suspended, 0u) << what;
    }
    EXPECT_TRUE(Pump([&] {
      return gnio_tls_endpoint_destroy(endpoint, nullptr) == GNIO_OK;
    })) << what;
    if (fetcher != nullptr) {
      size_t left = 1;
      EXPECT_EQ(gcfetch_destroy(fetcher, &left), GCFETCH_OK);
      EXPECT_EQ(left, 0u);
      fetcher = nullptr;
    }
    for (size_t i = 0; i < loops.size(); i++) {
      EXPECT_TRUE(Pump(
          [&] { return gnio_server_detach_loop(handles[i]) == GNIO_OK; }));
    }
    size_t outstanding = 0;
    EXPECT_TRUE(Pump([&] {
      return gnio_server_destroy(server, &outstanding) == GNIO_OK;
    })) << outstanding << " held " << what;
    server = nullptr;
    for (GCU_Loop * l : loops) {
      EXPECT_EQ(gcu_loop_destroy(l), GCU_LOOP_OK);
    }
    loops.clear();
    EXPECT_TRUE(names.waiting.empty());
  }
  ~Rig() {
    Finish();
  }
};

} // namespace fetchrig

#endif // GHOTI_IO_GCFETCH_TESTS_FETCH_RIG_H
