/**
 * @file
 *
 * The version the library reports.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/certificate-fetch/certificate-fetch.h>

#include <string>

TEST(Version, LinkedLibraryMatchesTheHeaders) {
  EXPECT_STREQ(gcfetch_version_string(), GCFETCH_VERSION_STRING);
  EXPECT_EQ(gcfetch_version_number(), GCFETCH_VERSION_NUMBER);
}

TEST(Version, NumberPacksOneBytePerComponent) {
  EXPECT_EQ(GCFETCH_MAKE_VERSION(1, 2, 3), 0x010203u);
  EXPECT_EQ(gcfetch_version_number(),
      GCFETCH_MAKE_VERSION(GCFETCH_VERSION_MAJOR, GCFETCH_VERSION_MINOR,
          GCFETCH_VERSION_PATCH));
}

TEST(Version, StringBeginsWithTheNumericComponents) {
  const std::string numbers = std::to_string(GCFETCH_VERSION_MAJOR) + "." +
      std::to_string(GCFETCH_VERSION_MINOR) + "." +
      std::to_string(GCFETCH_VERSION_PATCH);
  EXPECT_EQ(std::string(gcfetch_version_string()).rfind(numbers, 0), 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
