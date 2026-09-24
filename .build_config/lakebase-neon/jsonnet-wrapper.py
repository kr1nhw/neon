#!/usr/bin/env python3
"""jsonnet CLI wrapper using the _jsonnet python module (PyPI 'jsonnet' package).

HCE/openEuler lack a jsonnet rpm and codehub has no google/jsonnet mirror, so we
install the PyPI jsonnet wheel (provides the _jsonnet C extension) and wrap it
in a jsonnet CLI. Emulates the subset of the jsonnet command that
compute/Makefile uses (its `all` target):
  jsonnet --output-file FILE --ext-str k=v --tla-str k=v FILE.jsonnet
"""
import _jsonnet
import os
import sys


def main():
    out = None
    ext = {}
    tla = {}
    fn = None
    i = 1
    while i < len(sys.argv):
        a = sys.argv[i]
        if a == '--output-file':
            out = sys.argv[i + 1]
            i += 2
        elif a == '--ext-str':
            k, v = sys.argv[i + 1].split('=', 1)
            ext[k] = v
            i += 2
        elif a == '--tla-str':
            k, v = sys.argv[i + 1].split('=', 1)
            tla[k] = v
            i += 2
        elif a.startswith('--'):
            i += 1  # skip flags we don't emulate
        else:
            fn = a
            i += 1
    jp = [p for p in os.environ.get('JSONNET_PATH', '').split(':') if p]
    r = _jsonnet.evaluate_file(fn, ext_vars=ext, tla_vars=tla, jsonnet_path=jp)
    if out:
        with open(out, 'w') as f:
            f.write(r)
    else:
        sys.stdout.write(r)


if __name__ == '__main__':
    main()
