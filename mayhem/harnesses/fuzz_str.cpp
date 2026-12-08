// Fuzzes pythonic::builtins::str (split/strip/find/replace/count/join/startswith/endswith,
// slicing, case conversion), the runtime every Pythran-compiled module uses for Python str.
#include "fuzz_common.hpp"
#include "pythonic/include/types/list.hpp"
#include "pythonic/builtins/str/split.hpp"
#include "pythonic/builtins/str/strip.hpp"
#include "pythonic/builtins/str/lstrip.hpp"
#include "pythonic/builtins/str/rstrip.hpp"
#include "pythonic/builtins/str/find.hpp"
#include "pythonic/builtins/str/replace.hpp"
#include "pythonic/builtins/str/count.hpp"
#include "pythonic/builtins/str/join.hpp"
#include "pythonic/builtins/str/startswith.hpp"
#include "pythonic/builtins/str/endswith.hpp"
#include "pythonic/builtins/str/upper.hpp"
#include "pythonic/builtins/str/lower.hpp"
#include "pythonic/builtins/str/capitalize.hpp"
#include "pythonic/builtins/str/isdigit.hpp"
#include "pythonic/builtins/str/isalpha.hpp"
#include "pythonic/builtins/len.hpp"
#include "pythonic/types/list.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  FuzzedDataProvider fdp(data, size);
  // raw_bounds selects the two inputs pythran does not normalise the way Python does and that
  // crash on most fuzz inputs: str.find with a negative or past-the-end start (strstr on
  // c_str()+start reads out of bounds) and slicing with out-of-range bounds/negative steps.
  // Both stay reachable, but behind this rare mode byte so the rest of the str API is explored
  // too (a plain flag made half of all tiny inputs crash, and Mayhem's 5-iteration sanity check
  // never passed). The same mode keeps embedded NUL bytes: str::count/find use strstr on c_str(),
  // so a NUL in the needle matches as the empty string and count() walks past the end.
  bool raw_bounds = fdp.ConsumeIntegral<uint8_t>() == 0xA5;
  auto scrub = [raw_bounds](std::string v) {
    if (!raw_bounds)
      for (auto &c : v)
        if (c == '\0')
          c = '\1';
    return types::str(v);
  };
  types::str sep = scrub(fdp.ConsumeRandomLengthString(4));
  types::str rep = scrub(fdp.ConsumeRandomLengthString(8));
  long maxsplit = fdp.ConsumeIntegralInRange<int>(-1, 8);
  long start = fdp.ConsumeIntegralInRange<int>(-40, 40);
  long end = fdp.ConsumeIntegralInRange<int>(-40, 40);
  types::slice sl1 = fuzz_slice(fdp), sl2 = fuzz_slice(fdp);
  types::str s = scrub(fdp.ConsumeRemainingBytesAsString());
  long acc = 0;
  try {
    auto ws = builtins::str::split(s, types::none_type{}, maxsplit);
    acc += builtins::len(ws);
    for (auto const &w : ws)
      acc += builtins::len(w);
    if (builtins::len(sep) != 0) { // empty separator is a Python ValueError
      auto parts = builtins::str::split(s, sep, maxsplit);
      acc += builtins::len(parts);
      auto joined = builtins::str::join(sep, parts);
      acc += builtins::len(joined);
      acc += builtins::str::functor::count{}(s, sep);
      if (raw_bounds) {
        acc += builtins::str::find(s, sep, start, end);
        acc += builtins::str::find(s, sep, start);
      } else {
        long n = builtins::len(s);
        long st = (long)((unsigned long)start % (unsigned long)(n + 1));
        acc += builtins::str::find(s, sep, st, end);
        acc += builtins::str::find(s, sep, st);
      }
      auto r = builtins::str::replace(s, sep, rep, maxsplit < 0 ? std::numeric_limits<long>::max() : maxsplit);
      acc += builtins::len(r);
    }
    acc += builtins::len(builtins::str::strip(s));
    acc += builtins::len(builtins::str::lstrip(s, sep));
    acc += builtins::len(builtins::str::rstrip(s, sep));
    {
      // pythran's startswith/endswith do not normalise start/end the way Python does: a
      // negative start or a bound past len(s) throws std::out_of_range out of std::string::compare
      // (a known divergence, reported separately). Keep 0 <= start <= end <= len(s) (or end = -1,
      // the "to the end" default) so the fuzzer explores past that trivially reached abort.
      long n = builtins::len(s);
      long st = n ? (long)((unsigned long)start % (unsigned long)(n + 1)) : 0;
      long en = end < 0 ? -1 : st + (long)((unsigned long)end % (unsigned long)(n - st + 1));
      acc += builtins::str::startswith(s, sep, st, en);
      acc += builtins::str::endswith(s, sep, st, en);
    }
    acc += builtins::len(builtins::str::upper(s));
    acc += builtins::len(builtins::str::lower(s));
    acc += builtins::len(builtins::str::capitalize(s));
    acc += builtins::str::isdigit(s) + builtins::str::isalpha(s);
    long n = builtins::len(s);
    if (n > 0) {
      acc += (long)s[(long)(uint8_t)maxsplit % n].c;
      acc += (long)s[-1 - (long)((uint8_t)start % n)].c;
    }
    if (raw_bounds) {
      // Python slice semantics with arbitrary (possibly out-of-range) bounds and steps.
      types::str copy = s[sl1];
      acc += builtins::len(copy);
      acc += builtins::len(types::str(copy[sl2]));
      acc += builtins::len(types::str(s[sl1][sl2]));
    }
  } catch (types::BaseException const &) {
  }
  volatile long sink = acc;
  (void)sink;
  return 0;
}
