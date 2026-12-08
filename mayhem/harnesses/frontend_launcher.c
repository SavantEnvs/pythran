// ELF launcher for the Atheris front-end harness (Mayhem needs an ELF cmd). Puts the in-image
// Python dependency tree (/opt/toolchains/python, see mayhem/Dockerfile) on PYTHONPATH and
// execs `python3 fuzz_frontend.py <libFuzzer args...>`. The .py sits next to this binary's
// source; its path is baked in at build time.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef HARNESS_PY
#error "HARNESS_PY must be defined"
#endif

int main(int argc, char **argv)
{
  setenv("PYTHONPATH", "/opt/toolchains/python", 1);
  setenv("PYTHONDONTWRITEBYTECODE", "1", 1);
  char **args = calloc((size_t)argc + 3, sizeof(char *));
  if (!args)
    return 1;
  args[0] = "python3";
  args[1] = HARNESS_PY;
  for (int i = 1; i < argc; ++i)
    args[i + 1] = argv[i];
  execvp("python3", args);
  perror("execvp python3");
  return 1;
}
