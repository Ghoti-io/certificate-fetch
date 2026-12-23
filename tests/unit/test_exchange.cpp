/**
 * @file
 *
 * One exchange with a responder (src/fetch/exchange.c): the octets of the
 * request, and what each kind of response is read as.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "counting_allocator.h"

#include <gtest/gtest.h>

#include "../../src/fetch/exchange.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace {

using T = GCFETCH_ExchangeEventType;

struct Seen {
  std::vector<T> types;
  std::vector<unsigned> statuses; // each HEAD
  std::string body;
  bool declared = false;
  uint64_t declared_len = 0;
};

// A request, with everything it points at.
struct Asked {
  std::string method, target, body;
  std::vector<std::pair<std::string, std::string>> fields;
  GCFETCH_Request q;
  Asked(const std::string & m, const std::string & t, const std::string & host,
      std::vector<std::pair<std::string, std::string>> f = {},
      const std::string & content = "")
      : method(m), target(t), body(content), fields(std::move(f)) {
    std::memset(&q, 0, sizeof q);
    q.method = method.c_str();
    q.method_len = method.size();
    q.target = target.c_str();
    q.target_len = target.size();
    std::memcpy(q.authority, host.c_str(), host.size() + 1);
    q.authority_len = host.size();
    for (const auto & kv : fields) {
      q.fields[q.field_count++] = {kv.first.c_str(), kv.first.size(),
          kv.second.c_str(), kv.second.size()};
    }
    if (!body.empty()) {
      q.body = reinterpret_cast<const uint8_t *>(body.data());
      q.body_len = body.size();
    }
  }
};

class Exchange {
 public:
  explicit Exchange(const Asked & asked = Asked("GET", "/a", "a.test"),
      size_t head = 8192, size_t body = 4096) {
    EXPECT_EQ(gcfetch_exchange_create(
                  &asked.q, head, body, gcfetch_allocator_default(), &x),
        GCFETCH_OK);
  }
  ~Exchange() { gcfetch_exchange_destroy(x); }
  Exchange(const Exchange &) = delete;
  Exchange & operator=(const Exchange &) = delete;

  std::string Output() const {
    size_t n = 0;
    const uint8_t * p = gcfetch_exchange_output(x, &n);
    return std::string(reinterpret_cast<const char *>(p), n);
  }
  // Feed all of `bytes`, one call per piece, collecting events.
  void Feed(const std::string & bytes, Seen * seen, size_t piece = 0) {
    const uint8_t * p = reinterpret_cast<const uint8_t *>(bytes.data());
    for (size_t at = 0;;) {
      const size_t left = bytes.size() - at;
      size_t used = 0;
      GCFETCH_ExchangeEvent ev;
      EXPECT_EQ(gcfetch_exchange_feed(
                    x, p + at, piece ? std::min(piece, left) : left, &used, &ev),
          GCFETCH_OK);
      Note(ev, seen);
      at += used;
      if (ev.type == GCFETCH_EXCHANGE_NONE && (used == 0 || at >= bytes.size())) {
        break;
      }
    }
  }
  void Finish(Seen * seen) {
    GCFETCH_ExchangeEvent ev;
    gcfetch_exchange_finish(x, &ev);
    Note(ev, seen);
  }

 private:
  static void Note(const GCFETCH_ExchangeEvent & ev, Seen * s) {
    if (ev.type == GCFETCH_EXCHANGE_NONE) {
      return;
    }
    s->types.push_back(ev.type);
    if (ev.type == GCFETCH_EXCHANGE_HEAD) {
      s->statuses.push_back(ev.status);
      s->declared = ev.declares_length;
      s->declared_len = ev.content_length;
    }
    if (ev.type == GCFETCH_EXCHANGE_BODY) {
      s->body.append(reinterpret_cast<const char *>(ev.data), ev.len);
    }
  }
  GCFETCH_Exchange * x = nullptr;
};

T Last(const Seen & s) {
  return s.types.empty() ? GCFETCH_EXCHANGE_NONE : s.types.back();
}

TEST(Exchange, TheRequestIsWrittenExactly) {
  Exchange x(Asked("GET", "/ca.crl", "crl.test:8080",
      {{"User-Agent", "an-agent"}, {"Accept", "application/pkix-crl"},
          {"Connection", "close"}}));
  EXPECT_EQ(x.Output(),
      "GET /ca.crl HTTP/1.1\r\nHost: crl.test:8080\r\n"
      "User-Agent: an-agent\r\nAccept: application/pkix-crl\r\n"
      "Connection: close\r\n\r\n");
}

TEST(Exchange, APostCarriesItsLengthAndItsContent) {
  Exchange x(Asked("POST", "/ocsp", "o.test",
      {{"Content-Type", "application/ocsp-request"}, {"Connection", "close"}},
      "abcde"));
  EXPECT_EQ(x.Output(),
      "POST /ocsp HTTP/1.1\r\nHost: o.test\r\n"
      "Content-Type: application/ocsp-request\r\nConnection: close\r\n"
      "Content-Length: 5\r\n\r\nabcde");
}

TEST(Exchange, ALineThatCannotBeWrittenIsRefused) {
  const Asked bad("GET", "/a b", "a.test");
  GCFETCH_Exchange * x = nullptr;
  EXPECT_EQ(gcfetch_exchange_create(
                &bad.q, 8192, 64, gcfetch_allocator_default(), &x),
      GCFETCH_ERR_INVALID);
  EXPECT_EQ(x, nullptr);
}

TEST(Exchange, ReportsAHeadItsContentAndItsEnd) {
  Exchange x;
  Seen s;
  x.Feed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX: y\r\n\r\nhello", &s);
  ASSERT_GE(s.types.size(), 3u);
  EXPECT_EQ(s.types[0], GCFETCH_EXCHANGE_HEAD);
  EXPECT_EQ(s.statuses, std::vector<unsigned>{200});
  EXPECT_TRUE(s.declared);
  EXPECT_EQ(s.declared_len, 5u);
  EXPECT_EQ(s.body, "hello");
  EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_END);
  const size_t events = s.types.size();
  x.Finish(&s);
  EXPECT_EQ(s.types.size(), events) << "nothing follows the end";
}

TEST(Exchange, AnyPiecing) {
  const std::string response =
      "HTTP/1.1 200 OK\r\nContent-Type: x\r\nContent-Length: 11\r\n\r\nhello world";
  for (size_t piece : {1u, 2u, 3u, 7u, 100u}) {
    Exchange x;
    Seen s;
    x.Feed(response, &s, piece);
    EXPECT_EQ(s.body, "hello world") << piece;
    EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_END) << piece;
  }
}

TEST(Exchange, AChunkedBodyIsDecoded) {
  Exchange x;
  Seen s;
  x.Feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
         "3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n", &s);
  EXPECT_FALSE(s.declared);
  EXPECT_EQ(s.body, "abcdefg");
  EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_END);
}

TEST(Exchange, ACloseDelimitedBodyEndsWithTheConnection) {
  Exchange x;
  Seen s;
  x.Feed("HTTP/1.0 200 OK\r\n\r\nabc", &s);
  EXPECT_EQ(s.body, "abc");
  EXPECT_NE(Last(s), GCFETCH_EXCHANGE_END);
  x.Finish(&s);
  EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_END);
}

TEST(Exchange, ATruncatedBodyIsNeverAShortAnswer) {
  Exchange x;
  Seen s;
  x.Feed("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", &s);
  x.Finish(&s);
  EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_CUT)
      << "[check: fetch-short-body-complete]";
  for (T t : s.types) {
    EXPECT_NE(t, GCFETCH_EXCHANGE_END);
  }
}

TEST(Exchange, ACloseBeforeAnyResponseCuts) {
  Exchange x;
  Seen s;
  x.Finish(&s);
  EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_CUT);
  Exchange after_interim;
  Seen t;
  after_interim.Feed("HTTP/1.1 100 Continue\r\n\r\n", &t);
  after_interim.Finish(&t);
  EXPECT_EQ(Last(t), GCFETCH_EXCHANGE_CUT) << "an interim response is no answer";
}

TEST(Exchange, AnInterimHeadIsReportedAndTheFinalOneFollows) {
  Exchange x;
  Seen s;
  x.Feed("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"
         "Content-Length: 1\r\n\r\nx", &s);
  EXPECT_EQ(s.statuses, (std::vector<unsigned>{100, 200}));
  EXPECT_EQ(s.body, "x");
  EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_END);
}

TEST(Exchange, AnUpgradeIsRefused) {
  Exchange x;
  Seen s;
  x.Feed("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n"
         "Connection: Upgrade\r\n\r\n", &s);
  EXPECT_EQ(s.types, std::vector<T>{GCFETCH_EXCHANGE_CUT});
}

TEST(Exchange, ARedirectIsOnlyReported) {
  Exchange x;
  const std::string asked = x.Output();
  Seen s;
  x.Feed("HTTP/1.1 302 Found\r\nLocation: http://other.test/\r\n"
         "Content-Length: 0\r\n\r\n", &s);
  EXPECT_EQ(s.statuses, std::vector<unsigned>{302});
  EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_END);
  EXPECT_EQ(x.Output(), asked) << "nothing was written to follow it";
}

TEST(Exchange, TheContentIsBounded) {
  const Asked asked("GET", "/a", "a.test");
  {
    Exchange x(asked, 8192, 100);
    Seen s;
    x.Feed("HTTP/1.1 200 OK\r\nContent-Length: 101\r\n\r\n", &s);
    EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_CUT) << "[check: fetch-body-past-bound]";
    EXPECT_TRUE(s.body.empty());
  }
  {
    Exchange x(asked, 8192, 100);
    Seen s;
    x.Feed("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" +
        std::string(100, 'x'), &s);
    EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_END);
    EXPECT_EQ(s.body.size(), 100u);
  }
  {
    // Chunked and close-delimited bodies are bounded as they arrive.
    Exchange x(asked, 8192, 100);
    Seen s;
    x.Feed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "40\r\n" + std::string(64, 'x') + "\r\n40\r\n" + std::string(64, 'y') +
        "\r\n0\r\n\r\n", &s);
    EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_CUT);
    EXPECT_LE(s.body.size(), 100u);
  }
  {
    Exchange x(asked, 8192, 100);
    Seen s;
    x.Feed("HTTP/1.0 200 OK\r\n\r\n" + std::string(150, 'x'), &s, 50);
    EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_CUT);
    EXPECT_LE(s.body.size(), 100u);
  }
}

TEST(Exchange, TheHeadIsBounded) {
  const Asked asked("GET", "/a", "a.test");
  for (size_t extra : {0u, 1u}) {
    Exchange x(asked, 1024);
    Seen s;
    const std::string head = "HTTP/1.1 200 OK\r\nX: ";
    const std::string tail = "\r\nContent-Length: 0\r\n\r\n";
    const size_t fill = 1024 - head.size() - tail.size() + extra;
    x.Feed(head + std::string(fill, 'v') + tail, &s, 64);
    if (extra == 0) {
      EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_END);
    } else {
      EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_CUT) << "[check: fetch-head-unbounded]";
    }
  }
  // Endless fields, fed in pieces: cut at the bound, not held.
  Exchange x(asked, 1024);
  Seen s;
  x.Feed("HTTP/1.1 200 OK\r\n", &s);
  for (int i = 0; i < 200 && s.types.empty(); i++) {
    x.Feed("X-Filler: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n", &s);
  }
  EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_CUT);
}

TEST(Exchange, GarbageIsRefused) {
  for (const char * bad : {"garbage\r\n\r\n", "HTTP/2 200 OK\r\n\r\n",
           "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx",
           "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n"
           "Transfer-Encoding: chunked\r\n\r\nx",
           "HTTP/1.1 99 X\r\n\r\n"}) {
    Exchange x;
    Seen s;
    x.Feed(bad, &s);
    x.Finish(&s);
    EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_CUT) << bad;
    for (T t : s.types) {
      EXPECT_NE(t, GCFETCH_EXCHANGE_END) << bad;
    }
  }
}

TEST(Exchange, BytesAfterTheEndAreNotRead) {
  const std::string one = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n";
  Exchange x;
  Seen s;
  x.Feed(one + "x" + one + "y", &s);
  x.Feed(one + "z", &s);
  EXPECT_EQ(s.body, "x") << "[check: fetch-read-past-end]";
  EXPECT_EQ(Last(s), GCFETCH_EXCHANGE_END);
}

// Every allocation in turn refused, over the making and the reading.
TEST(Exchange, AFailedAllocationIsReported) {
  const Asked asked("POST", "/a", "a.test", {{"X", "y"}}, "content");
  const std::string answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
  bool whole = false;
  long fail = 0;
  for (; fail < 200 && !whole; fail++) {
    counting_allocator::Counting a;
    a.fail_at = fail;
    GCFETCH_Exchange * x = nullptr;
    GCFETCH_Result r =
        gcfetch_exchange_create(&asked.q, 8192, 64, &a.allocator, &x);
    if (r != GCFETCH_OK) {
      EXPECT_EQ(r, GCFETCH_ERR_OOM) << fail;
      EXPECT_EQ(x, nullptr) << fail;
    } else {
      size_t at = 0;
      GCFETCH_ExchangeEvent ev;
      do {
        size_t used = 0;
        r = gcfetch_exchange_feed(x,
            reinterpret_cast<const uint8_t *>(answer.data()) + at,
            answer.size() - at, &used, &ev);
        at += used;
      } while (r == GCFETCH_OK && ev.type != GCFETCH_EXCHANGE_END &&
          ev.type != GCFETCH_EXCHANGE_NONE);
      whole = r == GCFETCH_OK;
      EXPECT_EQ(ev.type, whole ? GCFETCH_EXCHANGE_END : GCFETCH_EXCHANGE_CUT)
          << fail;
      gcfetch_exchange_destroy(x);
    }
    EXPECT_EQ(a.allocations.load(), a.frees.load()) << fail;
  }
  EXPECT_TRUE(whole) << "a run with no refusal is the control";
  EXPECT_GT(fail, 5);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
