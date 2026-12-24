/**
 * @file
 *
 * The request a want's URL becomes (src/fetch/request.c): GET or POST at
 * RFC 5019's 255-octet line, the standard base64 with three characters
 * percent-encoded, the fields and no others.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "counting_allocator.h"

#include <gtest/gtest.h>

#include "../../src/fetch/fetch_internal.h"

#include <cstring>
#include <string>
#include <vector>

namespace {

struct Built {
  GCFETCH_Result result = GCFETCH_ERR_INTERNAL;
  GCFETCH_Request q;
  char * storage = nullptr;
  std::vector<uint8_t> request;
  std::string method, target, authority, body;
  std::vector<std::pair<std::string, std::string>> fields;

  Built(const std::string & url, GCFETCH_Kind kind,
      std::vector<uint8_t> req = {}) : request(req) {
    std::memset(&q, 0, sizeof q);
    result = gcfetch_request_build(url.data(), url.size(), kind,
        request.empty() ? nullptr : request.data(), request.size(),
        "an-agent", gcfetch_allocator_default(), &q, &storage);
    if (result != GCFETCH_OK) {
      return;
    }
    method.assign(q.method, q.method_len);
    target.assign(q.target, q.target_len);
    authority.assign(q.authority, q.authority_len);
    if (q.body) {
      body.assign(reinterpret_cast<const char *>(q.body), q.body_len);
    }
    for (size_t i = 0; i < q.field_count; i++) {
      fields.emplace_back(std::string(q.fields[i].name, q.fields[i].name_len),
          std::string(q.fields[i].value, q.fields[i].value_len));
    }
  }
  ~Built() {
    gcfetch_request_free(gcfetch_allocator_default(), storage);
  }
  bool Has(const std::string & name) const {
    for (const auto & f : fields) {
      if (f.first == name) {
        return true;
      }
    }
    return false;
  }
  std::string Get(const std::string & name) const {
    for (const auto & f : fields) {
      if (f.first == name) {
        return f.second;
      }
    }
    return "";
  }
};

// Ten groups of "AAA" encode to "QUFB" ten times: no `+`, `/` or `=`.
std::vector<uint8_t> Plain(size_t groups) {
  return std::vector<uint8_t>(3 * groups, 'A');
}
std::string PlainB64(size_t groups) {
  std::string s;
  for (size_t i = 0; i < groups; i++) {
    s += "QUFB";
  }
  return s;
}

// A URL whose GET form is exactly `total` octets for a plain request of
// `groups` groups: "http://o.test/" and a path of p octets, then "/" and the
// encoding.
std::string UrlForTotal(size_t total, size_t groups) {
  const std::string head = "http://o.test/";
  const size_t pad = total - head.size() - 1 - 4 * groups;
  return head + std::string(pad, 'p');
}

TEST(FetchRequest, AShortOcspRequestIsAGet) {
  const std::string url = UrlForTotal(255, 10);
  Built b(url, GCFETCH_KIND_OCSP, Plain(10));
  ASSERT_EQ(b.result, GCFETCH_OK);
  EXPECT_EQ(b.method, "GET") << "[check: fetch-post-short]";
  EXPECT_EQ(b.target, url.substr(std::strlen("http://o.test")) + "/" +
      PlainB64(10));
  EXPECT_EQ(b.authority, "o.test");
  EXPECT_TRUE(b.body.empty());
  EXPECT_FALSE(b.Has("Content-Type"));
  EXPECT_FALSE(b.Has("Content-Length"));
}

TEST(FetchRequest, ALongOcspRequestIsAPostOfTheRequestAsItWas) {
  const std::string url = UrlForTotal(256, 10);
  Built b(url, GCFETCH_KIND_OCSP, Plain(10));
  ASSERT_EQ(b.result, GCFETCH_OK);
  EXPECT_EQ(b.method, "POST") << "[check: fetch-get-long]";
  EXPECT_EQ(b.target, url.substr(std::strlen("http://o.test")));
  EXPECT_EQ(b.body, std::string(30, 'A'));
  EXPECT_EQ(b.Get("Content-Type"), "application/ocsp-request");
}

TEST(FetchRequest, TheGetBoundaryIsTheWholeUrl) {
  // One octet either side of 255, for requests of several sizes.
  for (size_t groups : {1u, 7u, 20u, 31u}) {
    for (size_t total : {254u, 255u, 256u, 257u}) {
      if (total < std::strlen("http://o.test/") + 1 + 4 * groups) {
        continue;
      }
      Built b(UrlForTotal(total, groups), GCFETCH_KIND_OCSP, Plain(groups));
      ASSERT_EQ(b.result, GCFETCH_OK);
      EXPECT_EQ(b.method, total <= 255 ? "GET" : "POST")
          << total << " octets with " << groups << " groups";
    }
  }
}

TEST(FetchRequest, AUrlWithNoPathCountsTheSlashItsRequestAdds) {
  // "http://o.test?ppp.../QUFB..." is asked for as "http://o.test/?ppp...".
  const std::string head = "http://o.test?";
  for (size_t total : {254u, 255u}) {
    const std::string url = head + std::string(total - head.size() - 1 - 40, 'p');
    Built b(url, GCFETCH_KIND_OCSP, Plain(10));
    ASSERT_EQ(b.result, GCFETCH_OK);
    EXPECT_EQ(b.method, total == 254 ? "GET" : "POST")
        << total << " [check: fetch-get-slash]";
  }
}

TEST(FetchRequest, TheEncodingIsStandardBase64WithThreeCharactersEscaped) {
  // 0xFB 0xEF 0xBE is "++++" and 0xFF 0xFF 0xFF is "////" in the standard
  // alphabet (RFC 4648 section 4), where base64url has "-" and "_" instead;
  // one byte of zero is "AA==".
  Built plus("http://o.test/ocsp", GCFETCH_KIND_OCSP, {0xFB, 0xEF, 0xBE});
  ASSERT_EQ(plus.result, GCFETCH_OK);
  EXPECT_EQ(plus.target, "/ocsp/%2B%2B%2B%2B") << "[check: fetch-base64url]";
  Built slash("http://o.test/ocsp", GCFETCH_KIND_OCSP, {0xFF, 0xFF, 0xFF});
  EXPECT_EQ(slash.target, "/ocsp/%2F%2F%2F%2F");
  Built pad("http://o.test/ocsp", GCFETCH_KIND_OCSP, {0x00});
  EXPECT_EQ(pad.target, "/ocsp/AA%3D%3D");
  EXPECT_EQ(pad.target.find_first_of("+=-_"), std::string::npos);
}

TEST(FetchRequest, ASlashIsNotAddedTwice) {
  Built b("http://o.test/ocsp/", GCFETCH_KIND_OCSP, Plain(1));
  ASSERT_EQ(b.result, GCFETCH_OK);
  EXPECT_EQ(b.target, "/ocsp/QUFB");
  Built none("http://o.test", GCFETCH_KIND_OCSP, Plain(1));
  ASSERT_EQ(none.result, GCFETCH_OK);
  EXPECT_EQ(none.target, "/QUFB");
}

TEST(FetchRequest, ACrlIsAGetOfTheUrlAsWritten) {
  Built b("http://c.test:8081/ca.crl?v=2", GCFETCH_KIND_CRL);
  ASSERT_EQ(b.result, GCFETCH_OK);
  EXPECT_EQ(b.method, "GET");
  EXPECT_EQ(b.target, "/ca.crl?v=2");
  EXPECT_EQ(b.authority, "c.test:8081");
  EXPECT_TRUE(b.body.empty());
  EXPECT_EQ(b.Get("Accept"), "application/pkix-crl");
  // A CRL URL is never a POST, however long.
  Built longer("http://c.test/" + std::string(400, 'p'), GCFETCH_KIND_CRL);
  ASSERT_EQ(longer.result, GCFETCH_OK);
  EXPECT_EQ(longer.method, "GET");
}

TEST(FetchRequest, TheFieldSetIsExactlyTheDesigns) {
  Built get(UrlForTotal(255, 10), GCFETCH_KIND_OCSP, Plain(10));
  ASSERT_EQ(get.result, GCFETCH_OK);
  ASSERT_EQ(get.fields.size(), 2u);
  EXPECT_TRUE(get.Has("User-Agent"));
  EXPECT_EQ(get.Get("Connection"), "close");
  Built post(UrlForTotal(256, 10), GCFETCH_KIND_OCSP, Plain(10));
  ASSERT_EQ(post.fields.size(), 3u);
  EXPECT_TRUE(post.Has("User-Agent"));
  EXPECT_EQ(post.Get("Connection"), "close");
  EXPECT_TRUE(post.Has("Content-Type"));
  Built crl("http://c.test/x", GCFETCH_KIND_CRL);
  ASSERT_EQ(crl.fields.size(), 3u);
  EXPECT_TRUE(crl.Has("Accept"));
  for (const Built * b : {&get, &post, &crl}) {
    for (const char * never : {"Proxy-Authorization", "Authorization",
             "Cookie", "Referer", "Via", "Forwarded", "X-Forwarded-For",
             "Expect", "Upgrade", "Transfer-Encoding", "Host"}) {
      EXPECT_FALSE(b->Has(never)) << never;
    }
  }
  // The agent is the one given, with nothing added to it.
  for (const Built * b : {&get, &post, &crl}) {
    EXPECT_EQ(b->Get("User-Agent"), "an-agent");
  }
}

TEST(FetchRequest, TheAuthorityIsTheDialedHost) {
  EXPECT_EQ(Built("http://a.test/x", GCFETCH_KIND_CRL).authority, "a.test");
  // RFC 9112 section 3.2: the authority as it was written, a port of 80
  // and the zeros of a port included.
  EXPECT_EQ(Built("http://a.test:80/x", GCFETCH_KIND_CRL).authority,
      "a.test:80") << "[check: fetch-host-port-dropped]";
  EXPECT_EQ(Built("http://a.test:0080/x", GCFETCH_KIND_CRL).authority,
      "a.test:0080");
  EXPECT_EQ(Built("http://A.Test/x", GCFETCH_KIND_CRL).authority, "A.Test");
  EXPECT_EQ(Built("http://a.test:81/x", GCFETCH_KIND_CRL).authority,
      "a.test:81");
  EXPECT_EQ(Built("http://[2001:db8::1]/x", GCFETCH_KIND_CRL).authority,
      "[2001:db8::1]");
  EXPECT_EQ(Built("http://[::1]:8080/x", GCFETCH_KIND_CRL).authority,
      "[::1]:8080");
  const std::string host(GCFETCH_HOST_MAX, 'h');
  EXPECT_EQ(Built("http://" + host + ":65535/", GCFETCH_KIND_CRL).authority,
      host + ":65535");
}

TEST(FetchRequest, ATargetStartsWithASlash) {
  EXPECT_EQ(Built("http://a.test", GCFETCH_KIND_CRL).target, "/");
  EXPECT_EQ(Built("http://a.test?x=1", GCFETCH_KIND_CRL).target, "/?x=1");
  EXPECT_EQ(Built("http://a.test/", GCFETCH_KIND_CRL).target, "/");
}

TEST(FetchRequest, ARefusedUrlBuildsNothing) {
  for (const char * bad : {"https://a.test/", "http://u@a.test/",
           "http://a.test/\r\nX: y", "http://a.test:0/", "", "ldap://a.test/"}) {
    Built b(bad, GCFETCH_KIND_OCSP, Plain(1));
    EXPECT_EQ(b.result, GCFETCH_ERR_INVALID) << bad;
    EXPECT_EQ(b.storage, nullptr) << bad;
  }
  EXPECT_EQ(Built("http://a.test/", static_cast<GCFETCH_Kind>(0)).result,
      GCFETCH_ERR_INVALID);
}

TEST(FetchRequest, ACrlWantCarriesNoRequestBody) {
  // An OCSP request handed with a CRL kind is not sent.
  Built b("http://a.test/x", GCFETCH_KIND_CRL, Plain(3));
  ASSERT_EQ(b.result, GCFETCH_OK);
  EXPECT_EQ(b.method, "GET");
  EXPECT_EQ(b.target, "/x");
  EXPECT_TRUE(b.body.empty());
}

TEST(FetchRequest, AnOcspWantWithoutARequestIsAGetOfTheUrl) {
  Built b("http://a.test/x", GCFETCH_KIND_OCSP);
  ASSERT_EQ(b.result, GCFETCH_OK);
  EXPECT_EQ(b.method, "GET");
  EXPECT_EQ(b.target, "/x");
}

TEST(FetchRequest, AFailedAllocationIsReportedAndLeavesNothing) {
  for (const bool post : {false, true}) {
    bool answered = false;
    for (int fail = 0; fail < 8 && !answered; fail++) {
      counting_allocator::Counting a;
      a.fail_at = fail;
      const std::string url = UrlForTotal(post ? 256 : 255, 10);
      GCFETCH_Request q;
      char * storage = nullptr;
      std::vector<uint8_t> req = Plain(10);
      GCFETCH_Result r = gcfetch_request_build(url.data(), url.size(),
          GCFETCH_KIND_OCSP, req.data(), req.size(), "an-agent",
          &a.allocator, &q, &storage);
      answered = r == GCFETCH_OK;
      if (!answered) {
        EXPECT_EQ(r, GCFETCH_ERR_OOM);
        EXPECT_EQ(storage, nullptr);
      }
      gcfetch_request_free(&a.allocator, storage);
      EXPECT_EQ(a.allocations.load(), a.frees.load());
    }
    EXPECT_TRUE(answered);
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
