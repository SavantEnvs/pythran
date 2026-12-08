// Known-answer tests for the pythonic C++ runtime (the code the fuzz targets exercise).
// Each CHECK compares a pythonic result with the value CPython/NumPy gives for the same
// expression and prints "PASS <name>" or "FAIL <name>"; mayhem/test.sh counts the lines.
#include <cstdio>
#include <cmath>
#include <string>
#include "pythonic/core.hpp"
#include "pythonic/types/str.hpp"
#include "pythonic/types/list.hpp"
#include "pythonic/types/dict.hpp"
#include "pythonic/types/set.hpp"
#include "pythonic/types/tuple.hpp"
#include "pythonic/include/types/ndarray.hpp"
#include "pythonic/types/ndarray.hpp"
#include "pythonic/builtins/str/split.hpp"
#include "pythonic/builtins/str/strip.hpp"
#include "pythonic/builtins/str/replace.hpp"
#include "pythonic/builtins/str/find.hpp"
#include "pythonic/builtins/str/join.hpp"
#include "pythonic/builtins/str/upper.hpp"
#include "pythonic/builtins/str/count.hpp"
#include "pythonic/builtins/list/sort.hpp"
#include "pythonic/builtins/filter.hpp"
#include "pythonic/builtins/map.hpp"
#include "pythonic/builtins/sum.hpp"
#include "pythonic/builtins/sorted.hpp"
#include "pythonic/builtins/len.hpp"
#include "pythonic/builtins/int_.hpp"
#include "pythonic/itertools/combinations.hpp"
#include "pythonic/numpy/roll.hpp"
#include "pythonic/numpy/sort.hpp"
#include "pythonic/numpy/cumsum.hpp"
#include "pythonic/numpy/unique.hpp"
#include "pythonic/numpy/median.hpp"
#include "pythonic/numpy/fromstring.hpp"
#include "pythonic/numpy/float64.hpp"
#include "pythonic/numpy/sum.hpp"
#include "pythonic/numpy/flip.hpp"
#include "pythonic/numpy/transpose.hpp"

using namespace pythonic;

static int failures = 0;
#define CHECK(name, cond)                                                       \
  do {                                                                          \
    bool ok_ = false;                                                           \
    try {                                                                       \
      ok_ = (cond);                                                             \
    } catch (...) {                                                             \
      ok_ = false;                                                              \
    }                                                                           \
    std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", name);                        \
    failures += !ok_;                                                           \
  } while (0)

template <class E>
static std::string join_longs(E const &e)
{
  std::string out;
  for (auto v : e)
    out += std::to_string((long)v) + ",";
  return out;
}

int main()
{
  using types::str;
  // str
  CHECK("split_ws", builtins::len(builtins::str::split(str("  a b\tc  "))) == 3);
  CHECK("split_empty", builtins::len(builtins::str::split(str(""))) == 0);
  CHECK("split_sep", builtins::len(builtins::str::split(str("a,,b"), str(","))) == 3);
  CHECK("split_maxsplit", builtins::str::split(str("a b c d"), types::none_type{}, 2)[2] == str("c d"));
  CHECK("strip", builtins::str::strip(str("  xy \n")) == str("xy"));
  CHECK("replace", builtins::str::replace(str("aaa"), str("a"), str("bc"), 2) == str("bcbca"));
  CHECK("find", builtins::str::find(str("hello"), str("ll")) == 2 && builtins::str::find(str("hello"), str("z")) == -1);
  CHECK("join", builtins::str::join(str("-"), builtins::str::split(str("x y z"))) == str("x-y-z"));
  CHECK("upper", builtins::str::upper(str("aBc1")) == str("ABC1"));
  CHECK("count", builtins::str::functor::count{}(str("abababa"), str("aba")) == 2);
  CHECK("slice_step", str(str("abcdef")[types::slice(1, 5, 2)]) == str("bd"));
  CHECK("slice_neg", str(str("abcdef")[types::slice(types::none_type{}, types::none_type{}, -1)]) == str("fedcba"));
  CHECK("int_parse", builtins::functor::int_{}(str("-42"), 10) == -42 && builtins::functor::int_{}(str("ff"), 16) == 255);
  // dict / set / list
  {
    types::dict<str, long> d = types::empty_dict();
    d[str("a")] = 1;
    d[str("b")] = 2;
    CHECK("dict_get", d.get(str("a"), 0L) == 1 && d.get(str("zz"), -5L) == -5);
    CHECK("dict_pop", d.pop(str("b")) == 2 && d.size() == 1);
    bool raised = false;
    try {
      types::dict<str, long> const &cd = d;
      (void)cd[str("missing")];
    } catch (types::KeyError const &) {
      raised = true;
    }
    CHECK("dict_keyerror", raised);
    CHECK("dict_setdefault", d.setdefault(str("c"), 9L) == 9 && d.size() == 2);
  }
  {
    types::set<long> s{1, 2, 3}, t{2, 3, 4};
    CHECK("set_ops", s.union_(t).size() == 4 && s.intersection(t).size() == 2 && s.difference(t).size() == 1);
  }
  {
    types::list<long> l{5, 3, 9, 1};
    builtins::list::sort(l);
    CHECK("list_sort", join_longs(l) == "1,3,5,9,");
    CHECK("list_slice", join_longs(l[types::slice(types::none_type{}, types::none_type{}, -2)]) == "9,3,");
    CHECK("filter", builtins::sum(builtins::filter([](long x) { return x > 2; }, l)) == 17);
    types::list<long> e = types::empty_list();
    CHECK("filter_empty", builtins::sum(builtins::filter([](long x) { return x > 2; }, e)) == 0);
    CHECK("map", builtins::sum(builtins::map([](long x) { return 2 * x; }, l)) == 36);
    long n = 0;
    for (auto const &c : itertools::combinations(l, 2)) {
      (void)c;
      ++n;
    }
    CHECK("combinations", n == 6);
  }
  // numpy
  {
    types::ndarray<long, types::pshape<long>> a(types::pshape<long>(5), 0L);
    for (long i = 0; i < 5; ++i)
      a.buffer[i] = i;
    CHECK("np_roll", join_longs(numpy::roll(a, 2)) == "3,4,0,1,2,");
    CHECK("np_roll_neg", join_longs(numpy::roll(a, -1)) == "1,2,3,4,0,");
    types::ndarray<long, types::pshape<long>> z(types::pshape<long>(0), 0L);
    CHECK("np_roll_empty", numpy::roll(z, 3).flat_size() == 0);
    CHECK("np_cumsum", join_longs(numpy::cumsum(a)) == "0,1,3,6,10,");
    CHECK("np_flip", join_longs(numpy::flip(a, 0)) == "4,3,2,1,0,");
    types::ndarray<long, types::pshape<long>> b(types::pshape<long>(6), 0L);
    long vals[6] = {3, 1, 3, 2, 1, 7};
    for (long i = 0; i < 6; ++i)
      b.buffer[i] = vals[i];
    CHECK("np_sort", join_longs(numpy::sort(b)) == "1,1,2,3,3,7,");
    CHECK("np_unique", join_longs(numpy::unique(b)) == "1,2,3,7,");
    CHECK("np_median", numpy::median(b) == 2.5);
    types::ndarray<long, types::pshape<long, long>> m(types::pshape<long, long>(2, 3), 0L);
    for (long i = 0; i < 6; ++i)
      m.buffer[i] = i;
    CHECK("np_sum_transpose", numpy::sum(numpy::transpose(m)) == 15);
    auto f = numpy::fromstring(str("1.5 2.5 -1"), numpy::functor::float64{}, -1, types::str(" "));
    CHECK("np_fromstring", f.flat_size() == 3 && std::fabs(numpy::sum(f) - 3.0) < 1e-12);
  }
  return failures ? 1 : 0;
}
