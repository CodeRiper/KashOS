#!/usr/bin/env python3
#
# Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
#
# SPDX-License-Identifier: BSD-2-Clause
#

import sys

for arg in sys.argv[1:]:
    sys.stdout.write(f'#line 1 "{arg}"\n')
    try:
        with open(arg, 'r', encoding='utf-8', errors='ignore') as f:
            sys.stdout.write(f.read())
            sys.stdout.write('\n')
    except Exception as e:
        sys.stderr.write(f"Error reading {arg}: {e}\n")
        sys.exit(1)
