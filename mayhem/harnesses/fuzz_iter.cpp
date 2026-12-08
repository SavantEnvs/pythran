// Fuzzes pythonic's lazy sequence builtins and itertools over fuzz-built (possibly empty)
// lists and strings: filter (predicate and None), map, zip, enumerate, reversed, sorted, sum,
// min/max, itertools.islice/combinations/permutations/product. Every view is consumed fully.
#include "fuzz_common.hpp"
#include "pythonic/types/list.hpp"
#include "pythonic/types/tuple.hpp"
#include "pythonic/types/dynamic_tuple.hpp"
#include "pythonic/builtins/filter.hpp"
#include "pythonic/builtins/map.hpp"
#include "pythonic/builtins/zip.hpp"
#include "pythonic/builtins/enumerate.hpp"
#include "pythonic/builtins/reversed.hpp"
#include "pythonic/builtins/sorted.hpp"
#include "pythonic/builtins/sum.hpp"
#include "pythonic/builtins/min.hpp"
#include "pythonic/builtins/max.hpp"
#include "pythonic/builtins/list.hpp"
#include "pythonic/builtins/len.hpp"
#include "pythonic/itertools/islice.hpp"
#include "pythonic/itertools/combinations.hpp"
#include "pythonic/itertools/permutations.hpp"
#include "pythonic/itertools/product.hpp"

template <class L>
static long consume(L &&seq)
{
  long acc = 0;
  for (auto &&x : seq) {
    (void)x;
    ++acc;
  }
  return acc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  FuzzedDataProvider fdp(data, size);
  long thr = fdp.ConsumeIntegral<int8_t>();
  long k = fdp.ConsumeIntegralInRange<int>(-3, 3);
  long start = fdp.ConsumeIntegralInRange<int>(0, 20);
  long stop = start + fdp.ConsumeIntegralInRange<int>(0, 20);
  long step = fdp.ConsumeIntegralInRange<int>(1, 4);
  long r = fdp.ConsumeIntegralInRange<int>(0, 4);
  int ops = fdp.ConsumeIntegral<uint16_t>();
  types::str txt = fuzz_str(fdp, 16);
  types::list<long> l = types::empty_list();
  types::list<long> l2 = types::empty_list();
  while (fdp.remaining_bytes() && l.size() < 64) {
    long v = fdp.ConsumeIntegral<int8_t>();
    if (v & 1)
      l.push_back(v);
    else
      l2.push_back(v);
  }
  long acc = 0;
  try {
    auto pred = [thr](long x) { return x > thr; };
    if (ops & 1)
      acc += builtins::sum(builtins::filter(pred, l));
    if (ops & 2)
      acc += consume(builtins::filter(builtins::None, l2));
    if (ops & 4)
      acc += consume(builtins::filter([](types::str const &c) { return c == "a"; }, txt));
    if (ops & 8)
      acc += builtins::sum(builtins::map([k](long x) { return x * k; }, l));
    if (ops & 16)
      for (auto const &t : builtins::zip(l, l2))
        acc += std::get<0>(t) - std::get<1>(t);
    if (ops & 32)
      for (auto const &t : builtins::enumerate(l2, k))
        acc += std::get<0>(t) * std::get<1>(t);
    if (ops & 64)
      acc += builtins::sum(builtins::reversed(l));
    if (ops & 128) {
      auto s = builtins::sorted(l2);
      acc += builtins::len(s);
      if (builtins::len(s))
        acc += builtins::min(s) + builtins::max(s);
    }
    if (ops & 256)
      acc += builtins::sum(itertools::islice(l, start, stop, step));
    if (ops & 512) {
      types::list<long> small(l.begin(), l.begin() + std::min<long>(l.size(), 10));
      acc += consume(itertools::combinations(small, r));
    }
    if (ops & 1024) {
      types::list<long> small(l2.begin(), l2.begin() + std::min<long>(l2.size(), 6));
      acc += consume(itertools::permutations(small, r));
    }
    if (ops & 2048) {
      types::list<long> a(l.begin(), l.begin() + std::min<long>(l.size(), 12));
      types::list<long> b(l2.begin(), l2.begin() + std::min<long>(l2.size(), 12));
      acc += consume(itertools::product(a, b));
    }
    if (ops & 4096)
      acc += builtins::sum(builtins::filter(pred, builtins::map([k](long x) { return x + k; }, itertools::islice(l2, start, stop, step))));
    if (ops & 8192)
      acc += builtins::len(builtins::functor::list{}(builtins::filter(pred, builtins::reversed(l))));
  } catch (types::BaseException const &) {
  }
  volatile long sink = acc;
  (void)sink;
  return 0;
}
