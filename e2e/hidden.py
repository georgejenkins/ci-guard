# Runs a program in a way that hides what it is. Usage: hidden.py memory|deleted|script
import os
import shutil
import sys
import tempfile

how = sys.argv[1]
if how == "deleted":
    path = os.path.join(tempfile.mkdtemp(), "gone")
    shutil.copy(sys.executable, path)
    fd = os.open(path, os.O_RDONLY)
    os.unlink(path)
else:
    fd = os.memfd_create("x", 0)
    with open(sys.executable, "rb") as f:
        os.write(fd, b"#!/bin/sh\necho it ran\n" if how == "script" else f.read())
os.set_inheritable(fd, True)
os.execve(fd if how == "memory" else f"/proc/self/fd/{fd}", [sys.executable, "-c", "print('it ran')"], {"PATH": "/usr/bin:/bin"})
