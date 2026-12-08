// Fuzzes pythonic::numpy sort/search/set routines on two fuzz-built (possibly empty) 1-D
// arrays, int64 and float64 (NaN/inf allowed): sort, argsort (+ fancy-index round trip),
// searchsorted (left/right), unique, bincount, digitize, intersect1d, union1d, setdiff1d,
// median, argmin/argmax, nonzero, interp. (convolve/correlate need numpy.dot, i.e. a BLAS,
// which this build does not link.)
#include <cmath>
#include <limits>
#include "fuzz_common.hpp"
#include "pythonic/include/types/ndarray.hpp"
#include "pythonic/types/ndarray.hpp"
#include "pythonic/numpy/sort.hpp"
#include "pythonic/numpy/argsort.hpp"
#include "pythonic/numpy/searchsorted.hpp"
#include "pythonic/numpy/unique.hpp"
#include "pythonic/numpy/bincount.hpp"
#include "pythonic/numpy/digitize.hpp"
#include "pythonic/numpy/intersect1d.hpp"
#include "pythonic/numpy/union1d.hpp"
#include "pythonic/numpy/setdiff1d.hpp"
#include "pythonic/numpy/median.hpp"
#include "pythonic/numpy/argmin.hpp"
#include "pythonic/numpy/argmax.hpp"
#include "pythonic/numpy/nonzero.hpp"
#include "pythonic/numpy/interp.hpp"
#include "pythonic/numpy/sum.hpp"

using arr_l = types::ndarray<long, types::pshape<long>>;
using arr_d = types::ndarray<double, types::pshape<long>>;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  FuzzedDataProvider fdp(data, size);
  int ops = fdp.ConsumeIntegral<uint32_t>();
  long n1 = fdp.ConsumeIntegralInRange<int>(0, 64);
  long n2 = fdp.ConsumeIntegralInRange<int>(0, 64);
  arr_l a(types::pshape<long>(n1), 0L), b(types::pshape<long>(n2), 0L);
  arr_d x(types::pshape<long>(n1), 0.), y(types::pshape<long>(n2), 0.);
  static const double specials[] = {std::numeric_limits<double>::quiet_NaN(), std::numeric_limits<double>::infinity(),
                                    -std::numeric_limits<double>::infinity(), -0.0};
  for (long i = 0; i < n1; ++i) {
    a.buffer[i] = fdp.ConsumeIntegral<int8_t>();
    int8_t v = fdp.ConsumeIntegral<int8_t>();
    x.buffer[i] = (v & 0x70) == 0x70 ? specials[v & 3] : v / 4.;
  }
  for (long i = 0; i < n2; ++i) {
    b.buffer[i] = fdp.ConsumeIntegral<int8_t>();
    int8_t v = fdp.ConsumeIntegral<int8_t>();
    y.buffer[i] = (v & 0x70) == 0x70 ? specials[v & 3] : v / 4.;
  }
  double acc = 0;
  try {
    if (ops & 1)
      acc += numpy::sum(numpy::sort(a)) + numpy::sum(numpy::sort(x));
    if (ops & 2) {
      auto idx = numpy::argsort(x);
      acc += numpy::sum(x[idx]) + numpy::sum(numpy::argsort(a));
    }
    if (ops & 4) {
      auto sa = numpy::sort(a);
      acc += numpy::sum(numpy::searchsorted(sa, b)) + numpy::sum(numpy::searchsorted(sa, b, types::str("right")));
      acc += numpy::searchsorted(sa, 3L);
    }
    if (ops & 8)
      acc += numpy::sum(numpy::unique(a)) + numpy::sum(numpy::unique(x));
    if (ops & 16) {
      arr_l nn(types::pshape<long>(n1), 0L); // bincount takes non-negative ints only
      for (long i = 0; i < n1; ++i)
        nn.buffer[i] = a.buffer[i] & 0x3f;
      acc += numpy::sum(numpy::bincount(nn));
      if (n1 == n2)
        acc += numpy::sum(numpy::bincount(nn, y));
    }
    if (ops & 32)
      acc += numpy::sum(numpy::digitize(x, numpy::sort(y)));
    if (ops & 64)
      acc += numpy::sum(numpy::intersect1d(a, b)) + numpy::sum(numpy::union1d(a, b)) + numpy::sum(numpy::setdiff1d(a, b));
    if ((ops & 128) && n1)
      acc += numpy::median(x) + numpy::median(a);
    if ((ops & 256) && n1)
      acc += numpy::argmin(x) + numpy::argmax(a);
    if (ops & 512)
      for (auto const &nz : numpy::nonzero(a))
        acc += numpy::sum(nz);
    if ((ops & 2048) && n2) {
      auto xp = numpy::sort(y);
      arr_d fp(types::pshape<long>(n2), 1.5);
      acc += numpy::sum(numpy::interp(x, xp, fp));
    }
  } catch (types::BaseException const &) {
  }
  volatile double sink = acc;
  (void)sink;
  return 0;
}
