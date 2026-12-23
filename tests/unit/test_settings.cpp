/**
 * @file
 *
 * The bounds on fetching (fetcher.h): their defaults, and which are refused.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/certificate-fetch/fetcher.h>

#include <functional>

namespace {

GCFETCH_Settings Defaults() {
  GCFETCH_Settings s;
  gcfetch_settings_default(&s);
  return s;
}

TEST(Settings, TheDefaultsAreTheDocumentedOnesAndAreAccepted) {
  const GCFETCH_Settings s = Defaults();
  EXPECT_EQ(s.max_bytes_in_flight, 32u << 20);
  EXPECT_EQ(s.max_crl_bytes, 8u << 20);
  EXPECT_EQ(s.max_fetches_per_loop, 64u);
  EXPECT_EQ(s.max_response_head_bytes, 8u << 10);
  EXPECT_EQ(s.fetch_ms, 4000u);
  EXPECT_EQ(s.url_ms, 2000u);
  EXPECT_EQ(gcfetch_settings_validate(&s), GCFETCH_OK);
  gcfetch_settings_default(nullptr);
  EXPECT_EQ(gcfetch_settings_validate(nullptr), GCFETCH_ERR_INVALID);
}

TEST(Settings, ZeroTurnsNoBoundOff) {
  const std::function<void(GCFETCH_Settings &)> zeros[] = {
      [](GCFETCH_Settings & s) { s.max_bytes_in_flight = 0; },
      [](GCFETCH_Settings & s) { s.max_crl_bytes = 0; },
      [](GCFETCH_Settings & s) { s.max_fetches_per_loop = 0; },
      [](GCFETCH_Settings & s) { s.max_response_head_bytes = 0; },
      [](GCFETCH_Settings & s) { s.fetch_ms = 0; },
      [](GCFETCH_Settings & s) { s.url_ms = 0; },
  };
  for (const auto & zero : zeros) {
    GCFETCH_Settings s = Defaults();
    zero(s);
    EXPECT_EQ(gcfetch_settings_validate(&s), GCFETCH_ERR_INVALID)
        << &zero - zeros << " [check: settings-zero]";
  }
}

// Each at its edge, and one past it.
TEST(Settings, ABoundThatCouldNotBeReachedIsRefused) {
  GCFETCH_Settings s = Defaults();
  s.max_crl_bytes = s.max_bytes_in_flight;
  EXPECT_EQ(gcfetch_settings_validate(&s), GCFETCH_OK);
  s.max_crl_bytes++;
  EXPECT_EQ(gcfetch_settings_validate(&s), GCFETCH_ERR_INVALID)
      << "[check: settings-crl-past-flight]";
  s = Defaults();
  s.url_ms = s.fetch_ms;
  EXPECT_EQ(gcfetch_settings_validate(&s), GCFETCH_OK);
  s.url_ms++;
  EXPECT_EQ(gcfetch_settings_validate(&s), GCFETCH_ERR_INVALID)
      << "[check: settings-url-past-fetch]";
}

TEST(Settings, TheResponseHeadHasALeastAndAMost) {
  GCFETCH_Settings s = Defaults();
  for (const size_t ok : {GCFETCH_RESPONSE_HEAD_MIN, GCFETCH_RESPONSE_HEAD_MAX}) {
    s.max_response_head_bytes = ok;
    EXPECT_EQ(gcfetch_settings_validate(&s), GCFETCH_OK) << ok;
  }
  for (const size_t bad :
      {GCFETCH_RESPONSE_HEAD_MIN - 1, GCFETCH_RESPONSE_HEAD_MAX + 1}) {
    s.max_response_head_bytes = bad;
    EXPECT_EQ(gcfetch_settings_validate(&s), GCFETCH_ERR_INVALID)
        << bad << " [check: settings-head-range]";
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
