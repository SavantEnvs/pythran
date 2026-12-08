// Fuzzes pythonic's Python containers through a byte-coded op stream: types::dict<str,long>
// (operator[], get, pop, popitem, setdefault, update, copy, iteration), types::set<long>
// (add/discard/remove/union/intersection/difference/symmetric_difference/subset tests) and
// types::list<long> (append/insert/pop/remove/index/extend/sort/reverse/slicing/slice
// assignment). Python exceptions (KeyError, ValueError, IndexError) surface as
// types::BaseException and are expected.
#include "fuzz_common.hpp"
#include "pythonic/types/dict.hpp"
#include "pythonic/types/set.hpp"
#include "pythonic/types/list.hpp"
#include "pythonic/types/tuple.hpp"
#include "pythonic/builtins/dict/get.hpp"
#include "pythonic/builtins/dict/pop.hpp"
#include "pythonic/builtins/dict/popitem.hpp"
#include "pythonic/builtins/dict/setdefault.hpp"
#include "pythonic/builtins/dict/update.hpp"
#include "pythonic/builtins/list/append.hpp"
#include "pythonic/builtins/list/insert.hpp"
#include "pythonic/builtins/list/pop.hpp"
#include "pythonic/builtins/list/remove.hpp"
#include "pythonic/builtins/list/extend.hpp"
#include "pythonic/builtins/list/sort.hpp"
#include "pythonic/builtins/list/reverse.hpp"
#include "pythonic/builtins/list/count.hpp"
#include "pythonic/bisect/bisect_left.hpp"
#include "pythonic/bisect/bisect_right.hpp"
#include "pythonic/builtins/len.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  FuzzedDataProvider fdp(data, size);
  types::dict<types::str, long> d = types::empty_dict();
  types::dict<types::str, long> d2 = types::empty_dict();
  types::set<long> s = types::empty_set();
  types::set<long> s2 = types::empty_set();
  types::list<long> l = types::empty_list();
  long acc = 0;
  int steps = 0;
  while (fdp.remaining_bytes() && steps++ < 256) {
    uint8_t op = fdp.ConsumeIntegral<uint8_t>();
    try {
      switch (op % 32) {
      case 0: d[fuzz_str(fdp, 6)] = fdp.ConsumeIntegral<int8_t>(); break;
      case 1: d2[fuzz_str(fdp, 6)] = fdp.ConsumeIntegral<int8_t>(); break;
      case 2: { types::dict<types::str, long> const &cd = d; acc += cd[fuzz_str(fdp, 6)]; break; } // KeyError if unset
      case 3: acc += d.get(fuzz_str(fdp, 6), -1L); break;
      case 4: acc += d.pop(fuzz_str(fdp, 6)); break; // KeyError if unset
      case 5: acc += d.pop(fuzz_str(fdp, 6), 0L); break;
      case 6: acc += std::get<1>(d.popitem()); break; // KeyError if empty
      case 7: acc += d.setdefault(fuzz_str(fdp, 6), 7L); break;
      case 8: d.update(d2); break;
      case 9: d2 = d.copy(); break;
      case 10: for (auto const &kv : d.items()) acc += std::get<1>(kv) + builtins::len(std::get<0>(kv)); break;
      case 11: acc += d.contains(fuzz_str(fdp, 6)) + d.size(); d.clear(); break;
      case 12: s.add(fdp.ConsumeIntegral<int8_t>()); break;
      case 13: s2.add(fdp.ConsumeIntegral<int8_t>()); break;
      case 14: s.discard((long)fdp.ConsumeIntegral<int8_t>()); break;
      case 15: {
        // set::remove of an absent element throws std::runtime_error, not KeyError (known
        // divergence, reported separately), so only remove present elements here.
        long x = fdp.ConsumeIntegral<int8_t>();
        if (s.contains(x)) s.remove(x);
        break;
      }
      case 16: acc += s.union_(s2).size() + s.intersection(s2).size(); break;
      case 17: acc += s.difference(s2).size() + s.symmetric_difference(s2).size(); break;
      case 18: acc += s.issubset(s2) + s.issuperset(s2) + s.isdisjoint(s2); break;
      case 19: s.intersection_update(s2); s2.symmetric_difference_update(s); break;
      case 20: builtins::list::append(l, (long)fdp.ConsumeIntegral<int8_t>()); break;
      case 21: builtins::list::insert(l, (long)fdp.ConsumeIntegral<int8_t>(), (long)fdp.ConsumeIntegral<int8_t>()); break;
      case 22: if (l.size()) acc += builtins::list::functor::pop{}(l, (long)fdp.ConsumeIntegralInRange<long>(-l.size(), l.size() - 1)); break;
      case 23: builtins::list::functor::remove{}(l, (long)fdp.ConsumeIntegral<int8_t>()); break; // ValueError if absent
      case 24: acc += l.index((long)fdp.ConsumeIntegral<int8_t>()); break; // ValueError if absent
      case 25: { types::list<long> e = l[fuzz_slice(fdp)]; builtins::list::extend(l, e); break; }
      case 26: builtins::list::sort(l); acc += bisect::bisect_left(l, (long)fdp.ConsumeIntegral<int8_t>()) + bisect::bisect_right(l, 0L); break;
      case 27: builtins::list::reverse(l); break;
      case 28: { auto v = l[fuzz_slice(fdp)]; for (long x : v) acc += x; acc += v.size(); break; }
      case 29: { auto v = l[fuzz_slice(fdp)][fuzz_slice(fdp)]; for (long x : v) acc += x; break; }
      case 30: { types::list<long> t = l; auto sl = fuzz_slice(fdp); t[sl] = l; acc += t.size(); l = t; break; }
      case 31: acc += builtins::list::functor::count{}(l, (long)fdp.ConsumeIntegral<int8_t>()); if (l.size() > 512) l = types::empty_list(); break;
      }
    } catch (types::BaseException const &) {
    }
  }
  volatile long sink = acc;
  (void)sink;
  return 0;
}
