// Fuzzes pythonic::numpy::fft (the bundled pocketfft: plan creation, radix and Bluestein paths,
// real/complex transforms) on fuzz-built 1-D/2-D float64 and complex128 arrays with fuzzed
// n (None or 1..300), axis and norm (None/"backward"/"ortho"/"forward").
#include <complex>
#include "fuzz_common.hpp"
#include "pythonic/include/types/ndarray.hpp"
#include "pythonic/types/ndarray.hpp"
#include "pythonic/types/complex.hpp"
#include "pythonic/numpy/fft/fft.hpp"
#include "pythonic/numpy/fft/ifft.hpp"
#include "pythonic/numpy/fft/rfft.hpp"
#include "pythonic/numpy/fft/irfft.hpp"
#include "pythonic/numpy/fft/hfft.hpp"
#include "pythonic/numpy/fft/ihfft.hpp"
#include "pythonic/numpy/sum.hpp"

template <class A>
static double mag(A const &r)
{
  double acc = 0;
  for (long i = 0, n = r.flat_size(); i < n; ++i)
    acc += std::abs(r.buffer[i]);
  return acc;
}

template <class A, class N, class Norm>
static double run(A const &re, types::ndarray<std::complex<double>, typename A::shape_t> const &cx, N n, long axis,
                  Norm norm, int ops)
{
  double acc = 0;
  if (ops & 1)
    acc += mag(numpy::fft::fft(cx, n, axis, norm));
  if (ops & 2)
    acc += mag(numpy::fft::ifft(cx, n, axis, norm));
  if (ops & 4)
    acc += mag(numpy::fft::rfft(re, n, axis, norm));
  if (ops & 8)
    acc += numpy::sum(numpy::fft::irfft(cx, n, axis, norm));
  if (ops & 16)
    acc += numpy::sum(numpy::fft::hfft(cx, n, axis, norm));
  if (ops & 32)
    acc += mag(numpy::fft::ihfft(re, n, axis, norm));
  if (ops & 64)
    acc += mag(numpy::fft::fft(re, n, axis, norm));
  return acc;
}

template <class A, class C>
static double dispatch(A const &re, C const &cx, FuzzedDataProvider &fdp, long ndim)
{
  int ops = fdp.ConsumeIntegral<uint8_t>();
  long axis = fdp.ConsumeIntegralInRange<int>(-(int)ndim, (int)ndim - 1);
  int which_norm = fdp.ConsumeIntegralInRange<int>(0, 3);
  bool has_n = fdp.ConsumeBool();
  long n = fdp.ConsumeIntegralInRange<int>(1, 300);
  static const char *norms[] = {"backward", "ortho", "forward"};
  if (which_norm == 0) {
    if (has_n)
      return run(re, cx, n, axis, types::none_type{}, ops);
    return run(re, cx, types::none_type{}, axis, types::none_type{}, ops);
  }
  types::str norm(norms[which_norm - 1]);
  if (has_n)
    return run(re, cx, n, axis, norm, ops);
  return run(re, cx, types::none_type{}, axis, norm, ops);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  FuzzedDataProvider fdp(data, size);
  bool two_d = fdp.ConsumeBool();
  long d0 = fdp.ConsumeIntegralInRange<int>(1, two_d ? 16 : 300);
  long d1 = two_d ? fdp.ConsumeIntegralInRange<int>(1, 16) : 1;
  double acc = 0;
  try {
    if (!two_d) {
      types::ndarray<double, types::pshape<long>> re(types::pshape<long>(d0), 0.);
      types::ndarray<std::complex<double>, types::pshape<long>> cx(types::pshape<long>(d0), std::complex<double>(0.));
      for (long i = 0; i < d0; ++i) {
        re.buffer[i] = fdp.ConsumeIntegral<int8_t>() / 8.;
        cx.buffer[i] = std::complex<double>(fdp.ConsumeIntegral<int8_t>(), fdp.ConsumeIntegral<int8_t>());
      }
      acc = dispatch(re, cx, fdp, 1);
    } else {
      types::ndarray<double, types::pshape<long, long>> re(types::pshape<long, long>(d0, d1), 0.);
      types::ndarray<std::complex<double>, types::pshape<long, long>> cx(types::pshape<long, long>(d0, d1),
                                                                         std::complex<double>(0.));
      for (long i = 0; i < d0 * d1; ++i) {
        re.buffer[i] = fdp.ConsumeIntegral<int8_t>() / 8.;
        cx.buffer[i] = std::complex<double>(fdp.ConsumeIntegral<int8_t>(), fdp.ConsumeIntegral<int8_t>());
      }
      acc = dispatch(re, cx, fdp, 2);
    }
  } catch (types::BaseException const &) {
  }
  volatile double sink = acc;
  (void)sink;
  return 0;
}
