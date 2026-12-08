// Fuzzes pythonic's text/binary readers on fuzz bytes: builtins.open + file.read/readline/
// readlines/seek/iteration over a scratch file, numpy.fromfile (text with sep, and binary
// with count/offset), numpy.fromstring (sep-separated text and binary), numpy.frombuffer,
// and int()/float() conversion of the lines read.
#include <unistd.h>
#include <cstdlib>
#include <string>
#include "fuzz_common.hpp"
#include "pythonic/include/types/ndarray.hpp"
#include "pythonic/types/ndarray.hpp"
#include "pythonic/types/file.hpp"
#include "pythonic/builtins/open.hpp"
#include "pythonic/builtins/file.hpp"
#include "pythonic/builtins/int_.hpp"
#include "pythonic/builtins/float_.hpp"
#include "pythonic/builtins/str/split.hpp"
#include "pythonic/builtins/len.hpp"
#include "pythonic/numpy/fromfile.hpp"
#include "pythonic/numpy/fromstring.hpp"
#include "pythonic/numpy/frombuffer.hpp"
#include "pythonic/numpy/float64.hpp"
#include "pythonic/numpy/int64.hpp"
#include "pythonic/numpy/uint8.hpp"
#include "pythonic/numpy/int32.hpp"
#include "pythonic/numpy/sum.hpp"

static std::string scratch_path;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
  // One scratch file per process, rewritten (truncated) for every input.
  const char *tmp = getenv("TMPDIR");
  std::string tmpl = std::string(tmp && *tmp ? tmp : "/tmp") + "/pythran_fuzz_XXXXXX";
  int fd = mkstemp(&tmpl[0]);
  if (fd < 0)
    abort();
  close(fd);
  scratch_path = tmpl;
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4)
    return -1;
  uint8_t mode = data[0];
  long count = (long)(int8_t)data[1];
  if (count < -1)
    count = -1;
  long offset = data[2] % (size - 4 + 1);
  long rd = (long)(int8_t)data[3];
  std::string body(reinterpret_cast<const char *>(data) + 4, size - 4);
  FILE *f = fopen(scratch_path.c_str(), "wb");
  if (!f)
    abort();
  fwrite(body.data(), 1, body.size(), f);
  fclose(f);
  types::str path(scratch_path);
  types::str content(body);
  static const char *seps[] = {" ", ",", "\n", ";"};
  types::str sep(seps[(mode >> 4) & 3]);
  long acc = 0;
  try {
    switch (mode & 7) {
    case 0: {
      types::file fh = builtins::open(path, "r");
      for (auto const &line : fh.readlines())
        for (auto const &w : builtins::str::split(line))
          acc += builtins::functor::int_{}(w, 10) + (long)builtins::functor::float_{}(w);
      fh.close();
      break;
    }
    case 1: {
      types::file fh = builtins::open(path, "r");
      acc += builtins::len(fh.readline(rd < 0 ? std::numeric_limits<long>::max() : rd));
      acc += builtins::len(fh.read(rd));
      fh.seek(offset);
      acc += fh.tell();
      for (auto const &line : fh)
        acc += builtins::len(line);
      fh.close();
      break;
    }
    case 2:
      acc += (long)numpy::sum(numpy::fromfile(path, numpy::functor::float64{}, count, sep));
      break;
    case 3:
      acc += numpy::sum(numpy::fromfile(path, numpy::functor::int64{}, count, types::str(), offset));
      break;
    case 4:
      acc += (long)numpy::sum(numpy::fromstring(content, numpy::functor::float64{}, count, sep));
      break;
    case 5:
      acc += numpy::sum(numpy::fromstring(content, numpy::functor::int32{}, count, types::kwonly{}, sep));
      break;
    case 6:
      acc += numpy::sum(numpy::frombuffer(content, numpy::functor::uint8{}, count, offset));
      break;
    case 7:
      acc += numpy::sum(numpy::frombuffer(content, numpy::functor::int32{}, count, offset));
      break;
    }
  } catch (types::BaseException const &) {
  }
  volatile long sink = acc;
  (void)sink;
  return 0;
}
