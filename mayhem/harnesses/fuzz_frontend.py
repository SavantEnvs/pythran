#!/usr/bin/env python3
"""Atheris harness for the Pythran compiler front end.

Input: Python source text with `#pythran export` lines, as a user hands to `pythran foo.py`.
Mode byte 0: parse only the export specs (pythran.spec.spec_parser, the ply grammar).
Mode byte 1: parse the specs and run the whole Python -> C++ translation
(pythran.toolchain.generate_cxx: frontend, syntax checks, analyses, transformations,
optimizations, type inference, backend). No C++ is compiled.

Rejections Pythran documents for bad input (PythranSyntaxError and its PythranTypeError
subclass, CPython's own SyntaxError/ValueError from ast.parse) are expected; any other
exception escapes and is a finding.
"""
import logging
import os
import sys
import warnings

import atheris

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
warnings.simplefilter('ignore')
# Pythran logs a warning per module without exports; set once at start-up, never changed by an input.
logging.disable(logging.CRITICAL)

with atheris.instrument_imports(include=['pythran']):
    import pythran.spec as spec
    from pythran.toolchain import generate_cxx
    from pythran.errors import PythranSyntaxError

EXPECTED = (PythranSyntaxError, SyntaxError)


def TestOneInput(data):
    if not data:
        return
    mode = data[0] & 1
    text = data[1:].decode('utf-8', errors='replace')
    try:
        specs = spec.spec_parser(text)
        if mode:
            generate_cxx('fuzzmod', text, specs)
    except EXPECTED:
        pass
    except ValueError as e:
        # ast.parse rejects NUL bytes with ValueError ("source code string cannot contain null bytes")
        if 'null bytes' not in str(e):
            raise


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == '__main__':
    main()
