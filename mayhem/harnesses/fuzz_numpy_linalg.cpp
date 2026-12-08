// Fuzzes pythonic::numpy linear algebra and reductions on fuzz-shaped float64 arrays with
// compatible shapes: dot (1-D/1-D, 2-D/1-D, 2-D/2-D, via CBLAS as upstream configures it),
// vdot, outer, cross, trace, diag, tril, triu, cumprod, mean/var with axis, linalg.norm
// (vector and matrix, several ord), linalg.matrix_power.
#include "fuzz_common.hpp"
#include "pythonic/include/types/ndarray.hpp"
#include "pythonic/types/ndarray.hpp"
#include "pythonic/numpy/dot.hpp"
#include "pythonic/numpy/vdot.hpp"
#include "pythonic/numpy/outer.hpp"
#include "pythonic/numpy/cross.hpp"
#include "pythonic/numpy/trace.hpp"
#include "pythonic/numpy/diag.hpp"
#include "pythonic/numpy/tril.hpp"
#include "pythonic/numpy/triu.hpp"
#include "pythonic/numpy/cumprod.hpp"
#include "pythonic/numpy/mean.hpp"
#include "pythonic/numpy/var.hpp"
#include "pythonic/numpy/linalg/norm.hpp"
#include "pythonic/numpy/linalg/matrix_power.hpp"
#include "pythonic/numpy/sum.hpp"

using vec = types::ndarray<double, types::pshape<long>>;
using mat = types::ndarray<double, types::pshape<long, long>>;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  FuzzedDataProvider fdp(data, size);
  int ops = fdp.ConsumeIntegral<uint16_t>();
  long r = fdp.ConsumeIntegralInRange<int>(1, 8), c = fdp.ConsumeIntegralInRange<int>(1, 8),
       k = fdp.ConsumeIntegralInRange<int>(1, 8);
  long off = fdp.ConsumeIntegralInRange<int>(-9, 9);
  long axis = fdp.ConsumeIntegralInRange<int>(0, 1);
  mat a(types::pshape<long, long>(r, c), 0.), b(types::pshape<long, long>(c, k), 0.);
  vec u(types::pshape<long>(c), 0.), v(types::pshape<long>(c), 0.);
  for (long i = 0; i < r * c; ++i)
    a.buffer[i] = fdp.ConsumeIntegral<int8_t>() / 16.;
  for (long i = 0; i < c * k; ++i)
    b.buffer[i] = fdp.ConsumeIntegral<int8_t>() / 16.;
  for (long i = 0; i < c; ++i) {
    u.buffer[i] = fdp.ConsumeIntegral<int8_t>() / 16.;
    v.buffer[i] = fdp.ConsumeIntegral<int8_t>() / 16.;
  }
  double acc = 0;
  try {
    if (ops & 1)
      acc += numpy::dot(u, v) + numpy::vdot(u, v);
    if (ops & 2)
      acc += numpy::sum(numpy::dot(a, u));
    if (ops & 4)
      acc += numpy::sum(numpy::dot(a, b));
    if (ops & 8)
      acc += numpy::sum(numpy::outer(u, v));
    if ((ops & 16) && (c == 2 || c == 3))
      acc += numpy::sum(numpy::cross(u, v));
    if (ops & 32)
      acc += numpy::trace(a, (int)off);
    if (ops & 64)
      acc += numpy::sum(numpy::diag(a, off)) + numpy::sum(numpy::diag(u, off));
    if (ops & 128)
      acc += numpy::sum(numpy::tril(a, (int)off)) + numpy::sum(numpy::triu(a, (int)off));
    if (ops & 256)
      acc += numpy::sum(numpy::cumprod(a, axis));
    if (ops & 512)
      acc += numpy::sum(numpy::mean(a, axis)) + numpy::sum(numpy::var(a, axis));
    if (ops & 1024)
      acc += numpy::linalg::norm(u) + numpy::linalg::norm(a);
    if (ops & 2048)
      acc += numpy::sum(numpy::linalg::norm(a, 1., axis)) + numpy::sum(numpy::linalg::norm(a, 2., axis));
    if (ops & 4096) {
      mat sq(types::pshape<long, long>(r, r), 0.);
      for (long i = 0; i < r * r; ++i)
        sq.buffer[i] = a.buffer[i % (r * c)];
      acc += numpy::sum(numpy::linalg::matrix_power(sq, (long)fdp.ConsumeIntegralInRange<int>(0, 6)));
    }
  } catch (types::BaseException const &) {
  }
  volatile double sink = acc;
  (void)sink;
  return 0;
}
