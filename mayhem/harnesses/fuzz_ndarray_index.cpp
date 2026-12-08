// Fuzzes ndarray indexing: Python slices with arbitrary bounds/steps (numpy_gexpr), slices of
// slices, integer indexing (negative indices wrapped the way Python does), 2-D a(s0, s1) views,
// fancy integer indexing, boolean masks, and assignment through those views, plus elementwise
// expressions over equally sized views.
#include "fuzz_common.hpp"
#include "pythonic/include/types/ndarray.hpp"
#include "pythonic/types/ndarray.hpp"
#include "pythonic/types/numpy_gexpr.hpp"
#include "pythonic/types/numpy_vexpr.hpp"
#include "pythonic/types/numpy_iexpr.hpp"
#include "pythonic/operator_/add.hpp"
#include "pythonic/operator_/mul.hpp"
#include "pythonic/operator_/gt.hpp"
#include "pythonic/numpy/sum.hpp"

using arr1 = types::ndarray<long, types::pshape<long>>;
using arr2 = types::ndarray<long, types::pshape<long, long>>;

template <class E>
static long total(E const &e)
{
  return numpy::sum(e);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  FuzzedDataProvider fdp(data, size);
  long n = fdp.ConsumeIntegralInRange<int>(0, 48);
  long r = fdp.ConsumeIntegralInRange<int>(0, 8), c = fdp.ConsumeIntegralInRange<int>(0, 8);
  arr1 a(types::pshape<long>(n), 0L);
  arr2 m(types::pshape<long, long>(r, c), 0L);
  for (long i = 0; i < n; ++i)
    a.buffer[i] = fdp.ConsumeIntegral<int8_t>();
  for (long i = 0; i < r * c; ++i)
    m.buffer[i] = fdp.ConsumeIntegral<int8_t>();
  long acc = 0;
  int steps = 0;
  try {
    while (fdp.remaining_bytes() && steps++ < 32) {
      switch (fdp.ConsumeIntegral<uint8_t>() % 12) {
      case 0: acc += total(a[fuzz_slice(fdp)]); break;
      case 1: acc += total(a[fuzz_slice(fdp)][fuzz_slice(fdp)]); break;
      case 2: { auto s = fuzz_slice(fdp); a[s] = fdp.ConsumeIntegral<int8_t>(); break; }
      case 3:
        if (n) {
          long i = fdp.ConsumeIntegralInRange<long>(-n, n - 1);
          acc += a[i < 0 ? i + n : i];
          a[i < 0 ? i + n : i] = fdp.ConsumeIntegral<int8_t>();
        }
        break;
      case 4: {
        arr1 idx(types::pshape<long>(fdp.ConsumeIntegralInRange<int>(0, 8)), 0L);
        if (n) {
          for (long i = 0; i < idx.flat_size(); ++i)
            idx.buffer[i] = fdp.ConsumeIntegralInRange<long>(0, n - 1);
          acc += total(a[idx]);
          a[idx] = 3L;
        }
        break;
      }
      case 5: {
        auto mask = operator_::gt(a, (long)fdp.ConsumeIntegral<int8_t>());
        acc += total(a[mask]);
        a[mask] = 1L;
        break;
      }
      case 6: {
        auto s1 = fuzz_slice(fdp), s2 = fuzz_slice(fdp);
        auto v1 = a[s1];
        auto v2 = a[s2];
        if (v1.flat_size() == v2.flat_size()) {
          acc += total(operator_::add(v1, operator_::mul(v2, 2L)));
          a[s1] = v2; // overlapping assignment, as `a[s1] = a[s2]` in Python
        }
        break;
      }
      case 7: acc += total(m(fuzz_slice(fdp), fuzz_slice(fdp))); break;
      case 8: { auto s0 = fuzz_slice(fdp), s1 = fuzz_slice(fdp); m(s0, s1) = fdp.ConsumeIntegral<int8_t>(); break; }
      case 9:
        if (r) {
          long i = fdp.ConsumeIntegralInRange<long>(0, r - 1);
          acc += total(m[i]);
          acc += total(m[i][fuzz_slice(fdp)]);
        }
        break;
      case 10: acc += total(m[fuzz_slice(fdp)]); break;
      case 11:
        if (c) {
          long j = fdp.ConsumeIntegralInRange<long>(0, c - 1);
          acc += total(m(fuzz_slice(fdp), j));
        }
        break;
      }
    }
    acc += total(a) + total(m);
  } catch (types::BaseException const &) {
  }
  volatile long sink = acc;
  (void)sink;
  return 0;
}
