// Shared helpers for the pythonic runtime harnesses (header-only, no Python).
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <fuzzer/FuzzedDataProvider.h>

#include "pythonic/core.hpp"
#include "pythonic/types/str.hpp"
#include "pythonic/types/exceptions.hpp"

using namespace pythonic;

// A pythonic str built from fuzz bytes (at most max_len bytes).
static inline types::str fuzz_str(FuzzedDataProvider &fdp, size_t max_len = 64)
{
  return types::str(fdp.ConsumeRandomLengthString(max_len));
}

// Python-style optional slice bound: None or a small (possibly negative) int.
static inline types::none<long> fuzz_bound(FuzzedDataProvider &fdp)
{
  if (fdp.ConsumeBool())
    return types::none_type{};
  return (long)fdp.ConsumeIntegralInRange<int>(-80, 80);
}

static inline types::slice fuzz_slice(FuzzedDataProvider &fdp)
{
  types::none<long> lo = fuzz_bound(fdp), hi = fuzz_bound(fdp);
  types::none<long> st = types::none_type{};
  if (fdp.ConsumeBool()) {
    long s = fdp.ConsumeIntegralInRange<int>(-5, 5);
    st = s == 0 ? 1 : s; // step 0 is a Python ValueError; pythran leaves it to the caller
  }
  return types::slice(lo, hi, st);
}
