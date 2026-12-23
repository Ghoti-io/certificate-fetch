/**
 * @file
 *
 * Result strings.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/certificate-fetch/certificate-fetch.h>

#include <set>
#include <string>

TEST(ResultString, EveryResultHasItsOwnDescription) {
  std::set<std::string> seen;
  const std::string unknown = gcfetch_result_string(GCFETCH_RESULT_COUNT);
  for (int i = GCFETCH_OK; i < GCFETCH_RESULT_COUNT; i++) {
    const char * text = gcfetch_result_string((GCFETCH_Result)i);
    ASSERT_NE(text, nullptr) << i;
    EXPECT_STRNE(text, "") << i;
    EXPECT_NE(text, unknown) << i;
    EXPECT_TRUE(seen.insert(text).second) << i << " repeats " << text;
  }
}

TEST(ResultString, ValuesOutsideTheEnumAreDescribedAsUnknown) {
  EXPECT_STREQ(
      gcfetch_result_string(GCFETCH_RESULT_COUNT), "Unknown error");
  EXPECT_STREQ(
      gcfetch_result_string((GCFETCH_Result)(GCFETCH_RESULT_COUNT + 1)),
      "Unknown error");
}

TEST(ResultString, SuccessIsZero) {
  EXPECT_EQ(GCFETCH_OK, 0);
}

// The vocabulary is the one every Ghoti.io library shares, in the same order,
// so that a value means the same thing whichever library returned it.
TEST(Result, VocabularyIsTheSuitesInItsOrder) {
  EXPECT_EQ(GCFETCH_ERR_IO, 1);
  EXPECT_EQ(GCFETCH_ERR_FORMAT, 2);
  EXPECT_EQ(GCFETCH_ERR_UNSUPPORTED, 3);
  EXPECT_EQ(GCFETCH_ERR_LIMIT, 4);
  EXPECT_EQ(GCFETCH_ERR_CORRUPT, 5);
  EXPECT_EQ(GCFETCH_ERR_OOM, 6);
  EXPECT_EQ(GCFETCH_ERR_INVALID, 7);
  EXPECT_EQ(GCFETCH_ERR_INTERNAL, 8);
  // The library's own, after the shared ones.
  EXPECT_EQ(GCFETCH_ERR_REFUSED, 9);
  EXPECT_EQ(GCFETCH_RESULT_COUNT, 10);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
