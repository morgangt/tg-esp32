// Standalone driver for libFuzzer-style targets when clang/libFuzzer is not
// available (e.g. gcc + ASan/UBSan). Replays files/directories given on the
// command line, then runs -runs=N random byte-level mutations of them.
#include <dirent.h>
#include <sys/stat.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

static std::vector<std::vector<uint8_t>> gSeeds;

static void load(const std::string& path) {
  struct stat st;
  if (stat(path.c_str(), &st) != 0) return;
  if (S_ISDIR(st.st_mode)) {
    DIR* d = opendir(path.c_str());
    if (!d) return;
    while (dirent* e = readdir(d)) {
      if (e->d_name[0] == '.') continue;
      load(path + "/" + e->d_name);
    }
    closedir(d);
    return;
  }
  FILE* f = std::fopen(path.c_str(), "rb");
  if (!f) return;
  std::vector<uint8_t> buf;
  uint8_t tmp[4096];
  size_t n;
  while ((n = std::fread(tmp, 1, sizeof tmp, f)) > 0) buf.insert(buf.end(), tmp, tmp + n);
  std::fclose(f);
  gSeeds.push_back(std::move(buf));
}

int main(int argc, char** argv) {
  long runs = 20000;
  unsigned seed = 1;
  for (int i = 1; i < argc; ++i) {
    if (!std::strncmp(argv[i], "-runs=", 6)) runs = std::atol(argv[i] + 6);
    else if (!std::strncmp(argv[i], "-seed=", 6)) seed = unsigned(std::atol(argv[i] + 6));
    else if (argv[i][0] != '-') load(argv[i]);
  }
  for (auto& s : gSeeds) LLVMFuzzerTestOneInput(s.data(), s.size());
  std::fprintf(stderr, "replayed %zu inputs\n", gSeeds.size());
  if (gSeeds.empty()) gSeeds.emplace_back();
  std::mt19937 rng(seed);
  std::vector<uint8_t> cur;
  for (long r = 0; r < runs; ++r) {
    cur = gSeeds[rng() % gSeeds.size()];
    int edits = 1 + int(rng() % 8);
    for (int e = 0; e < edits; ++e) {
      switch (rng() % 6) {
        case 0:  // flip a bit
          if (!cur.empty()) cur[rng() % cur.size()] ^= uint8_t(1u << (rng() % 8));
          break;
        case 1:  // random byte
          if (!cur.empty()) cur[rng() % cur.size()] = uint8_t(rng());
          break;
        case 2:  // truncate
          if (!cur.empty()) cur.resize(rng() % cur.size());
          break;
        case 3:  // insert random bytes
          for (int k = int(rng() % 8); k > 0; --k) cur.insert(cur.begin() + long(cur.empty() ? 0 : rng() % (cur.size() + 1)), uint8_t(rng()));
          break;
        case 4:  // interesting 32-bit value
          if (cur.size() >= 4) {
            static const uint32_t kVals[] = {0, 1, 0x7fffffff, 0x80000000u, 0xffffffffu, 0x1cb5c415u, 254, 255, 0xfe000000u};
            uint32_t v = kVals[rng() % (sizeof kVals / sizeof kVals[0])];
            std::memcpy(&cur[(rng() % (cur.size() / 4)) * 4], &v, 4);
          }
          break;
        case 5:  // splice another seed
          if (gSeeds.size() > 1) {
            auto& o = gSeeds[rng() % gSeeds.size()];
            if (!o.empty()) {
              size_t at = cur.empty() ? 0 : rng() % cur.size();
              size_t from = rng() % o.size();
              cur.resize(at);
              cur.insert(cur.end(), o.begin() + long(from), o.end());
            }
          }
          break;
      }
    }
    LLVMFuzzerTestOneInput(cur.data(), cur.size());
  }
  std::fprintf(stderr, "ran %ld mutations, no crash\n", runs);
  return 0;
}
