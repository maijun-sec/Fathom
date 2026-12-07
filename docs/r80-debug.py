#!/usr/bin/env python3
# Copyright (c) 2026 maijun
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""R80: Trace which family w32CreateFile + CloseHandle falls into."""
import re, subprocess, sys
import os

# Find a Cwe404 w32CreateFile file and dump its IR via surefire debug
src_path = r"D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master\C\testcases\CWE404_Improper_Resource_Shutdown\CWE404_Improper_Resource_Shutdown__w32CreateFile_close_01.c"

print(f"src: {src_path}")
print(f"exists: {os.path.exists(src_path)}")
print()
print("File contents (first 80 lines):")
with open(src_path, "r", encoding="utf-8") as f:
    for i, line in enumerate(f.read().split("\n")[:80]):
        print(f"  {i+1:3d}: {line}")
