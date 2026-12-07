// Minimal dependency-free test harness.
#pragma once

#include <cstdio>
#include <cstdlib>
#include <functional>
#include <string>
#include <vector>

namespace tt {
struct Case {
  const char* name;
  std::function<void()> fn;
};
inline std::vector<Case>& registry() {
  static std::vector<Case> r;
  return r;
}
inline int& failures() {
  static int f = 0;
  return f;
}
struct Reg {
  Reg(const char* n, std::function<void()> f) { registry().push_back({n, std::move(f)}); }
};
}  // namespace tt

#define TT_CAT2(a, b) a##b
#define TT_CAT(a, b) TT_CAT2(a, b)
#define TEST(name)                                              \
  static void name();                                           \
  static tt::Reg TT_CAT(reg_, name)(#name, name);               \
  static void name()

#define CHECK(cond)                                                              \
  do {                                                                           \
    if (!(cond)) {                                                               \
      std::fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
      ++tt::failures();                                                          \
    }                                                                            \
  } while (0)

#define REQUIRE(cond)                                                            \
  do {                                                                           \
    if (!(cond)) {                                                               \
      std::fprintf(stderr, "  FAIL %s:%d: %s (fatal)\n", __FILE__, __LINE__, #cond); \
      ++tt::failures();                                                          \
      return;                                                                    \
    }                                                                            \
  } while (0)

#define CHECK_EQ(a, b)                                                           \
  do {                                                                           \
    auto _va = (a);                                                              \
    auto _vb = (b);                                                              \
    if (!(_va == _vb)) {                                                         \
      std::fprintf(stderr, "  FAIL %s:%d: %s == %s\n", __FILE__, __LINE__, #a, #b); \
      ++tt::failures();                                                          \
    }                                                                            \
  } while (0)

#define TEST_MAIN()                                                              \
  int main(int argc, char** argv) {                                              \
    int ran = 0;                                                                 \
    for (auto& c : tt::registry()) {                                             \
      if (argc > 1 && std::string(argv[1]) != c.name) continue;                  \
      int before = tt::failures();                                               \
      c.fn();                                                                    \
      ++ran;                                                                     \
      std::fprintf(stderr, "%s %s\n", tt::failures() == before ? "ok  " : "FAIL", c.name); \
    }                                                                            \
    std::fprintf(stderr, "%d tests, %d failures\n", ran, tt::failures());        \
    return tt::failures() ? 1 : 0;                                               \
  }
