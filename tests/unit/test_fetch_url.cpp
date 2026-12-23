/**
 * @file
 *
 * The revocation fetcher's URL reader (src/fetch/url.c): which `http:` URLs
 * it reads and every shape of one it refuses.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include "../../src/fetch/fetch_internal.h"

#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/address.h>

#include <cctype>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

std::string Text(const GCU_Socket_Address & a) {
  char text[GCU_SOCKET_ADDRESS_STRING_MAX];
  return gcu_socket_address_format(&a, text, sizeof text) == GCU_SOCKET_OK
      ? text
      : "";
}

GCFETCH_Result Read(const std::string & url, GCFETCH_Url * out = nullptr) {
  GCFETCH_Url scratch;
  return gcfetch_url_parse(url.data(), url.size(), out ? out : &scratch);
}

// For a result that is read afterwards, the text must outlive the call: a
// literal does, a temporary string does not.
GCFETCH_Result Read(const char * url, GCFETCH_Url * out) {
  return gcfetch_url_parse(url, std::strlen(url), out);
}

std::string View(const char * p, size_t n) {
  return std::string(p, n);
}

TEST(FetchUrl, ReadsAnOrdinaryUrl) {
  GCFETCH_Url u;
  ASSERT_EQ(Read("http://ocsp.example.test/ca/1?x=y", &u), GCFETCH_OK);
  EXPECT_EQ(View(u.host, u.host_len), "ocsp.example.test");
  EXPECT_EQ(u.port, 80);
  EXPECT_FALSE(u.explicit_port);
  EXPECT_FALSE(u.ipv6);
  EXPECT_EQ(View(u.path, u.path_len), "/ca/1?x=y");
}

TEST(FetchUrl, TheSchemeIsHttpInAnyCase) {
  EXPECT_EQ(Read("HTTP://a.test/"), GCFETCH_OK);
  EXPECT_EQ(Read("hTtP://a.test/"), GCFETCH_OK);
  EXPECT_EQ(Read("HtTp://a.test/"), GCFETCH_OK);
  for (const char * bad : {"https://a.test/", "ldap://a.test/", "ftp://a.test/",
           "file:///etc/passwd", "httpx://a.test/", "http:/a.test/",
           "http:a.test/", "//a.test/", "a.test/", "http//a.test/",
           "https://", "ldap://a.test/cn=x", "data:text/plain,x", "",
           "xttp://a.test/", "Xttp://a.test/", "ittp://a.test/"}) {
    EXPECT_EQ(Read(bad), GCFETCH_ERR_INVALID)
        << bad << " [check: url-scheme-open]";
  }
}

// Each octet of "http://" wrong in turn, the rest right: a reader that stops
// comparing at one of them (the first letter, say) reads a scheme it must not.
TEST(FetchUrl, EveryOctetOfTheSchemeIsCompared) {
  const std::string good = "http://a.test/";
  for (size_t i = 0; i < 7; i++) {
    for (const char wrong : {'x', 'i', 'g', 'z', '.'}) {
      std::string s = good;
      s[i] = wrong;
      EXPECT_EQ(Read(s), GCFETCH_ERR_INVALID)
          << s << " [check: url-scheme-letter]";
    }
  }
  // The letter's other case is the same letter.
  for (size_t i = 0; i < 4; i++) {
    std::string s = good;
    s[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(s[i])));
    EXPECT_EQ(Read(s), GCFETCH_OK) << s;
  }
}

TEST(FetchUrl, ThePortIsOneToSixtyFiveThousandFiveHundredThirtyFive) {
  GCFETCH_Url u;
  ASSERT_EQ(Read("http://a.test:8080/x", &u), GCFETCH_OK);
  EXPECT_EQ(u.port, 8080);
  EXPECT_TRUE(u.explicit_port);
  ASSERT_EQ(Read("http://a.test:80/x", &u), GCFETCH_OK);
  EXPECT_EQ(u.port, 80);
  ASSERT_EQ(Read("http://a.test:1", &u), GCFETCH_OK);
  EXPECT_EQ(u.port, 1);
  ASSERT_EQ(Read("http://a.test:65535/", &u), GCFETCH_OK);
  EXPECT_EQ(u.port, 65535);
  for (const char * bad : {"http://a.test:0/", "http://a.test:00/",
           "http://a.test:65536/", "http://a.test:99999/",
           "http://a.test:100000/", "http://a.test:-1/", "http://a.test:+1/",
           "http://a.test:/", "http://a.test:", "http://a.test:80a/",
           "http://a.test:0x50/", "http://a.test:8 0/", "http://a.test:1:2/",
           "http://a.test:000000/", "http://a.test:4294967376/"}) {
    EXPECT_EQ(Read(bad), GCFETCH_ERR_INVALID) << bad;
  }
}

TEST(FetchUrl, UserinfoIsRefused) {
  for (const char * bad : {"http://user@a.test/", "http://user:pw@a.test/",
           "http://@a.test/", "http://a.test@b.test/", "http://a.test:80@b.test/",
           "http://a.test%40b.test@c.test/", "http://x@/"}) {
    EXPECT_EQ(Read(bad), GCFETCH_ERR_INVALID) << bad;
  }
  // An at sign past the authority is part of the path.
  EXPECT_EQ(Read("http://a.test/x@y"), GCFETCH_OK);
}

TEST(FetchUrl, AnEmptyOrOverlongHostIsRefused) {
  EXPECT_EQ(Read("http:///path"), GCFETCH_ERR_INVALID);
  EXPECT_EQ(Read("http://"), GCFETCH_ERR_INVALID);
  EXPECT_EQ(Read("http://:80/"), GCFETCH_ERR_INVALID);
  EXPECT_EQ(Read("http://?q"), GCFETCH_ERR_INVALID);
  const std::string longest(GCFETCH_HOST_MAX, 'a');
  EXPECT_EQ(Read("http://" + longest + "/"), GCFETCH_OK);
  EXPECT_EQ(Read("http://" + longest + "a/"), GCFETCH_ERR_INVALID);
}

TEST(FetchUrl, TheWholeUrlIsBounded) {
  // The spec's own figure, not the constant: a constant asserted through
  // itself moves with the mutation that changes it.
  const std::string head = "http://a.test/";
  EXPECT_EQ(Read(head + std::string(2048 - head.size(), 'p')), GCFETCH_OK);
  EXPECT_EQ(Read(head + std::string(2048 - head.size() + 1, 'p')),
      GCFETCH_ERR_INVALID) << "[check: url-length-bound]";
}

TEST(FetchUrl, EveryOctetIsPrintableAscii) {
  // Every octet, in the host, the path, the query, the scheme and the port.
  const char * shapes[] = {"http://a.teXst/", "http://a.test/pXq",
      "http://a.test/?X", "Xttp://a.test/", "http://a.test:8X/"};
  for (int c = 0; c < 256; c++) {
    const bool refused = c < 0x21 || c > 0x7E || c == '\\' || c == '#';
    for (const char * shape : shapes) {
      std::string s(shape);
      s[s.find('X')] = static_cast<char>(c);
      GCFETCH_Url u;
      GCFETCH_Result r = gcfetch_url_parse(s.data(), s.size(), &u);
      if (refused) {
        EXPECT_EQ(r, GCFETCH_ERR_INVALID) << "octet " << c << " in " << shape;
      }
    }
  }
}

TEST(FetchUrl, ControlCharactersNeverReachTheRequest) {
  // CVE-2026-118766 and its kin: a line break in a URL makes a second
  // request or a second field.
  for (const char * bad : {"http://a.test/\r\nHost: evil", "http://a.test/ x",
           "http://a.test/\tx", "http://a.test/\nx", "http://a.test/\x7f",
           "http://a.test/\x80", "http://a.test/\xff", "http://a\r.test/",
           "http://a.test/x\r"}) {
    EXPECT_EQ(Read(bad), GCFETCH_ERR_INVALID)
        << bad << " [check: url-control-accepted]";
  }
  EXPECT_EQ(Read(std::string("http://a.test/\0x", 16)), GCFETCH_ERR_INVALID);
  EXPECT_EQ(Read(std::string("http://a.te\0st/", 15)), GCFETCH_ERR_INVALID);
  // Percent-encoded line breaks are text to the reader, and stay text.
  EXPECT_EQ(Read("http://a.test/%0d%0a"), GCFETCH_OK);
}

TEST(FetchUrl, NoFragmentAndNoBackslash) {
  for (const char * bad : {"http://a.test/#frag", "http://a.test#x",
           "http://a.test/x#", "http://a.test\\x", "http://a.test/\\x",
           "http:\\\\a.test/", "http://a.test\\@b.test/", "http://a.test:80\\"}) {
    EXPECT_EQ(Read(bad), GCFETCH_ERR_INVALID) << bad;
  }
}

TEST(FetchUrl, HostsAreNamesOrLiterals) {
  GCFETCH_Url u;
  ASSERT_EQ(Read("http://192.0.2.7:81/x", &u), GCFETCH_OK);
  EXPECT_EQ(View(u.host, u.host_len), "192.0.2.7");
  EXPECT_EQ(u.port, 81);
  ASSERT_EQ(Read("http://[2001:db8::1]/x", &u), GCFETCH_OK);
  EXPECT_TRUE(u.ipv6);
  EXPECT_EQ(View(u.host, u.host_len), "2001:db8::1");
  EXPECT_EQ(u.port, 80);
  ASSERT_EQ(Read("http://[::1]:8080/x", &u), GCFETCH_OK);
  EXPECT_EQ(View(u.host, u.host_len), "::1");
  EXPECT_EQ(u.port, 8080);
  for (const char * bad : {"http://[::1/x", "http://[]/x", "http://[::1]x/",
           "http://[::1]:/x", "http://[not-an-address]/", "http://[::g]/",
           "http://[1]/", "http://a.test]/", "http://a[b]c/", "http://a b/",
           "http://a.test\"/", "http://a<b>/", "http://a.test|x/",
           "http://a^b/", "http://a`b/", "http://a{b}/", "http://a%zz/",
           "http://a%2/", "http://a%/", "http://%/"}) {
    EXPECT_EQ(Read(bad), GCFETCH_ERR_INVALID) << bad;
  }
}

// A percent-encoded octet in a host is dialed as the text it is and never
// decoded, so it could only name another host than the one it spells.
TEST(FetchUrl, AHostIsNeverPercentEncoded) {
  for (const char * bad : {"http://a%41.test/", "http://a%2e.test/",
           "http://%31%32%37.0.0.1/", "http://a.test%2f/", "http://a%00b/",
           "http://a%0d%0aX-Evil:1/"}) {
    EXPECT_EQ(Read(bad), GCFETCH_ERR_INVALID) << bad << " [check: url-host-pct]";
  }
}

// A name whose last label is a number is an address to a resolver in more
// spellings than RFC 3986's, so only the dotted quad is read.
TEST(FetchUrl, ANumericHostIsADottedQuadOrNothing) {
  GCFETCH_Url u;
  for (const char * ok : {"http://127.0.0.1/", "http://0.0.0.0/",
           "http://255.255.255.255/", "http://10.1.2.3:8080/x",
           "http://a1.test/", "http://1e3.test/", "http://123abc.test/",
           "http://x.0xg/", "http://xn--a.test/", "http://localhost./"}) {
    EXPECT_EQ(Read(ok, &u), GCFETCH_OK) << ok;
  }
  for (const char * bad : {"http://127.1/", "http://127.0.1/",
           "http://2130706433/", "http://0x7f.1/", "http://0x7f000001/",
           "http://0X7F.0.0.1/", "http://010.0.0.1/", "http://127.0.0.01/",
           "http://1.2.3/", "http://1.2.3.4.5/", "http://256.1.1.1/",
           "http://1.2.3.256/", "http://a.b.123/", "http://1.2.3.4./",
           "http://1..2.3/", "http://.1.2.3.4/", "http://1/", "http://0/",
           "http://0x/", "http://1.2.3.0x4/", "http://127.0.0.1.test.123/",
           "http://4294967295/", "http://00.0.0.0/"}) {
    EXPECT_EQ(Read(bad), GCFETCH_ERR_INVALID)
        << bad << " [check: url-numeric-host]";
  }
}

TEST(FetchUrl, TheDottedQuadIsReadByItsOctets) {
  uint8_t a[4];
  const char * ok = "192.168.10.255";
  ASSERT_EQ(gcfetch_parse_ipv4(ok, std::strlen(ok), a), 1);
  EXPECT_EQ(a[0], 192);
  EXPECT_EQ(a[1], 168);
  EXPECT_EQ(a[2], 10);
  EXPECT_EQ(a[3], 255);
  for (const char * bad : {"", "1", "1.2.3", "1.2.3.4.", ".1.2.3.4",
           "1.2.3.4.5", "1.2.3.-4", "1.2.3.4a", "1.2.3.+4", "1.2.3.0004",
           "1.2.3. 4", "999.1.1.1", "1.1.1.1 "}) {
    EXPECT_EQ(gcfetch_parse_ipv4(bad, std::strlen(bad), a), 0) << bad;
  }
}

TEST(FetchUrl, AnIpv6AddressIsReadByTheGrammarNotByTheCharacters) {
  struct Case { const char * text; const char * hex; };
  const Case ok[] = {
      {"::", "00000000000000000000000000000000"},
      {"::1", "00000000000000000000000000000001"},
      {"1::", "00010000000000000000000000000000"},
      {"1::8", "00010000000000000000000000000008"},
      {"1:2:3:4:5:6:7:8", "00010002000300040005000600070008"},
      {"2001:db8::1", "20010db8000000000000000000000001"},
      {"2001:DB8:0:0:0:0:0:1", "20010db8000000000000000000000001"},
      {"fe80::1", "fe800000000000000000000000000001"},
      {"::ffff:1.2.3.4", "00000000000000000000ffff01020304"},
      {"::ffff:7f00:1", "00000000000000000000ffff7f000001"},
      {"64:ff9b::1.2.3.4", "0064ff9b000000000000000001020304"},
      {"1:2:3:4:5:6:1.2.3.4", "00010002000300040005000601020304"},
      {"::1:2:3:4:5:6:7", "00000001000200030004000500060007"},
      {"1:2:3:4:5:6:7::", "00010002000300040005000600070000"},
  };
  for (const Case & c : ok) {
    uint8_t a[16];
    ASSERT_EQ(gcfetch_parse_ipv6(c.text, std::strlen(c.text), a), 1)
        << c.text;
    std::string hex;
    for (uint8_t b : a) {
      char t[3];
      std::snprintf(t, sizeof t, "%02x", b);
      hex += t;
    }
    EXPECT_EQ(hex, c.hex) << c.text;
    std::string url = std::string("http://[") + c.text + "]/";
    EXPECT_EQ(Read(url), GCFETCH_OK) << url;
  }
  for (const char * bad : {"", ":", ":::", "1::2::3", "1:2:3:4:5:6:7:8:9",
           "1:2:3:4:5:6:7", "12345::", ":1:2", "1:2:", "1:", "::1:", "::1.2.3",
           "::1.2.3.4.5", "::01.2.3.4", "1:2:3:4:5:6:7:1.2.3.4",
           "1::2:3:4:5:6:7:8", "::g", "fe80::1%25eth0", "fe80::1%eth0",
           "1.2.3.4", "::1.2.3.4:1", "::ffff:1.2.3.4.5", "1:2:3:4:5:6:7:8::",
           "::/64", "::1 ", "0x1::", "1:2:3:4:5:6:7:8:", "-::1"}) {
    uint8_t a[16];
    EXPECT_EQ(gcfetch_parse_ipv6(bad, std::strlen(bad), a), 0) << bad;
    const std::string url = std::string("http://[") + bad + "]/";
    EXPECT_EQ(Read(url), GCFETCH_ERR_INVALID) << url << " [check: url-ipv6-grammar]";
  }
}

// RFC 9112 section 3.2.1: the target is an origin-form, so the path and the
// query are RFC 3986 path-abempty and query, and nothing else.
TEST(FetchUrl, ThePathAndQueryAreRfc3986) {
  for (const char * ok : {"http://a.test/", "http://a.test/a/b/c.crl",
           "http://a.test/%41%2f%7E", "http://a.test/a:b@c", "http://a.test/!$&'()*+,;=-._~",
           "http://a.test/?q=a/b?c", "http://a.test?x", "http://a.test//",
           "http://a.test/x%0d%0a", "http://a.test/;a=b/c", "http://a.test/%FF"}) {
    EXPECT_EQ(Read(ok), GCFETCH_OK) << ok;
  }
  for (const char * bad : {"http://a.test/\"b", "http://a.test/<x>",
           "http://a.test/^", "http://a.test/`", "http://a.test/{x}",
           "http://a.test/a|b", "http://a.test/[x]", "http://a.test/x]",
           "http://a.test/%zz", "http://a.test/%2", "http://a.test/%", "http://a.test/x%",
           "http://a.test/%%41", "http://a.test/?q=\"", "http://a.test/?<",
           "http://a.test/?%g0", "http://a.test?%", "http://a.test/a%2g"}) {
    EXPECT_EQ(Read(bad), GCFETCH_ERR_INVALID) << bad << " [check: url-path-syntax]";
  }
}

TEST(FetchUrl, TheAuthorityIsKeptAsWritten) {
  GCFETCH_Url u;
  ASSERT_EQ(Read("http://A.Test:0080/x?y", &u), GCFETCH_OK);
  EXPECT_EQ(View(u.authority, u.authority_len), "A.Test:0080");
  EXPECT_EQ(u.port, 80);
  EXPECT_TRUE(u.explicit_port);
  ASSERT_EQ(Read("http://[::1]:8080", &u), GCFETCH_OK);
  EXPECT_EQ(View(u.authority, u.authority_len), "[::1]:8080");
  ASSERT_EQ(Read("http://a.test?q", &u), GCFETCH_OK);
  EXPECT_EQ(View(u.authority, u.authority_len), "a.test");
  EXPECT_FALSE(u.explicit_port);
}

TEST(FetchUrl, AQueryNeedsNoPath) {
  GCFETCH_Url u;
  ASSERT_EQ(Read("http://a.test?x=1", &u), GCFETCH_OK);
  EXPECT_EQ(View(u.host, u.host_len), "a.test");
  EXPECT_EQ(View(u.path, u.path_len), "?x=1");
  ASSERT_EQ(Read("http://a.test", &u), GCFETCH_OK);
  EXPECT_EQ(u.path_len, 0u);
}

TEST(FetchUrl, ArgumentsAreChecked) {
  GCFETCH_Url u;
  EXPECT_EQ(gcfetch_url_parse(nullptr, 5, &u), GCFETCH_ERR_INVALID);
  EXPECT_EQ(gcfetch_url_parse("http://a.test/", 14, nullptr),
      GCFETCH_ERR_INVALID);
  EXPECT_EQ(gcfetch_url_parse("http://a.test/", 0, &u), GCFETCH_ERR_INVALID);
  // A refused URL leaves the result as it was.
  u.port = 1234;
  EXPECT_EQ(Read("ftp://a.test/", &u), GCFETCH_ERR_INVALID);
  EXPECT_EQ(u.port, 1234);
}

TEST(FetchUrl, AHostThatIsAnAddressIsOneAndAnyOtherIsNot) {
  GCU_Socket_Address a;
  GCFETCH_Url u;
  const char * v4 = "http://127.0.0.1:81/x";
  ASSERT_EQ(gcfetch_url_parse(v4, std::strlen(v4), &u), GCFETCH_OK);
  ASSERT_EQ(gcfetch_url_address(&u, &a), 1);
  EXPECT_EQ(Text(a), "127.0.0.1:81");
  EXPECT_EQ(gnio_address_classify(&a), unsigned(GNIO_ADDRESS_LOOPBACK));
  const char * v6 = "http://[::ffff:10.0.0.1]/x";
  ASSERT_EQ(gcfetch_url_parse(v6, std::strlen(v6), &u), GCFETCH_OK);
  ASSERT_EQ(gcfetch_url_address(&u, &a), 1);
  EXPECT_EQ(gnio_address_classify(&a), unsigned(GNIO_ADDRESS_PRIVATE));
  for (const char * name : {"http://a.test/", "http://localhost/",
           "http://localhost./", "http://1e3.test/", "http://0x.test/"}) {
    ASSERT_EQ(gcfetch_url_parse(name, std::strlen(name), &u), GCFETCH_OK)
        << name;
    EXPECT_EQ(gcfetch_url_address(&u, &a), 0) << name;
  }
  EXPECT_EQ(gcfetch_url_address(nullptr, &a), 0);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
