// Fuzzes pythonic::numpy array manipulation on fuzz-shaped 1-D/2-D/3-D int64 arrays (any
// dimension may be 0): roll, rollaxis, flip, swapaxes, transpose, rot90, repeat, delete_,
// reshape, unique, sort, argsort, cumsum, fancy indexing, array_split, median, reshape.
#include "fuzz_common.hpp"
#include "pythonic/include/types/ndarray.hpp"
#include "pythonic/types/ndarray.hpp"
#include "pythonic/numpy/roll.hpp"
#include "pythonic/numpy/rollaxis.hpp"
#include "pythonic/numpy/flip.hpp"
#include "pythonic/numpy/swapaxes.hpp"
#include "pythonic/numpy/transpose.hpp"
#include "pythonic/numpy/rot90.hpp"
#include "pythonic/numpy/repeat.hpp"
#include "pythonic/numpy/delete_.hpp"
#include "pythonic/numpy/unique.hpp"
#include "pythonic/numpy/sort.hpp"
#include "pythonic/numpy/argsort.hpp"
#include "pythonic/numpy/cumsum.hpp"
#include "pythonic/numpy/array_split.hpp"
#include "pythonic/numpy/median.hpp"
#include "pythonic/numpy/sum.hpp"
#include "pythonic/builtins/len.hpp"

template <class A>
static void fill(A &a, FuzzedDataProvider &fdp)
{
  long n = a.flat_size();
  for (long i = 0; i < n; ++i)
    a.buffer[i] = fdp.ConsumeIntegralInRange<int>(-100, 100);
}

template <size_t N, class A>
static long exercise(A const &a, FuzzedDataProvider &fdp)
{
  long acc = 0;
  long n = a.flat_size();
  long shift = fdp.ConsumeIntegralInRange<int>(-20, 20);
  long axis = fdp.ConsumeIntegralInRange<int>(0, (int)N - 1);
  long axis2 = fdp.ConsumeIntegralInRange<int>(0, (int)N - 1);
  int ops = fdp.ConsumeIntegral<uint16_t>();
  if (ops & 1)
    acc += numpy::sum(numpy::roll(a, shift));
  if (ops & 2)
    acc += numpy::sum(numpy::roll(a, shift, axis));
  if (ops & 4)
    acc += numpy::sum(numpy::rollaxis(a, axis, axis2));
  if (ops & 8)
    acc += numpy::sum(numpy::flip(a, axis));
  if (ops & 16)
    acc += numpy::sum(numpy::swapaxes(a, axis, axis2));
  if (ops & 32)
    acc += numpy::sum(numpy::transpose(a));
  if (ops & 64) {
    if constexpr (N >= 2)
      acc += numpy::sum(numpy::rot90(a, (int)shift));
  }
  if (ops & 128)
    acc += numpy::sum(numpy::repeat(a, (long)fdp.ConsumeIntegralInRange<int>(0, 4)));
  if ((ops & 256) && n > 0)
    acc += numpy::sum(numpy::delete_(a, (long)fdp.ConsumeIntegralInRange<long>(0, n - 1)));
  if ((ops & 512) && n > 0) // reshape to (k, n/k) for a divisor k of n
    for (long k = fdp.ConsumeIntegralInRange<long>(1, n); k <= n; ++k)
      if (n % k == 0) {
        acc += numpy::sum(numpy::transpose(a.reshape(types::pshape<long, long>(k, n / k))));
        break;
      }
  if (ops & 1024)
    acc += numpy::sum(numpy::unique(a));
  if (ops & 2048)
    acc += numpy::sum(numpy::sort(a, axis));
  if (ops & 4096)
    acc += numpy::sum(numpy::argsort(a, axis));
  if (ops & 8192)
    acc += numpy::sum(numpy::cumsum(a, axis));
  if ((ops & 16384) && n > 0) {
    types::ndarray<long, types::pshape<long>> idx(types::pshape<long>(4), 0L);
    for (long i = 0; i < 4; ++i)
      idx.buffer[i] = fdp.ConsumeIntegralInRange<long>(0, n - 1);
    acc += numpy::sum(a.reshape(types::pshape<long>(n))[idx]);
  }
  if (ops & 32768) {
    long nb = fdp.ConsumeIntegralInRange<int>(1, 8);
    for (auto const &part : numpy::array_split(a, nb))
      acc += numpy::sum(part);
    if (n > 0)
      acc += (long)numpy::median(a);
  }
  acc += numpy::sum(a.reshape(types::pshape<long>(n)));
  return acc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  FuzzedDataProvider fdp(data, size);
  int ndim = fdp.ConsumeIntegralInRange<int>(1, 3);
  long d0 = fdp.ConsumeIntegralInRange<int>(0, 8);
  long d1 = fdp.ConsumeIntegralInRange<int>(0, 6);
  long d2 = fdp.ConsumeIntegralInRange<int>(0, 5);
  long acc = 0;
  try {
    if (ndim == 1) {
      types::ndarray<long, types::pshape<long>> a(types::pshape<long>(d0 * d1 + d2), 0L);
      fill(a, fdp);
      acc = exercise<1>(a, fdp);
    } else if (ndim == 2) {
      types::ndarray<long, types::pshape<long, long>> a(types::pshape<long, long>(d0, d1), 0L);
      fill(a, fdp);
      acc = exercise<2>(a, fdp);
    } else {
      types::ndarray<long, types::pshape<long, long, long>> a(types::pshape<long, long, long>(d0, d1, d2), 0L);
      fill(a, fdp);
      acc = exercise<3>(a, fdp);
    }
  } catch (types::BaseException const &) {
  }
  volatile long sink = acc;
  (void)sink;
  return 0;
}
