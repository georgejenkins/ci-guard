t() { echo "--- $1"; shift; "$@" 2>&1 | head -2; }
mkdir -p a; printf '#!/usr/bin/perl\nprint "ran\\n";\n' > a/p; printf '#!/usr/bin/env perl\nprint "ran\\n";\n' > a/e; printf '#!/bin/sh\necho ran\n' > a/s; chmod +x a/*
t "denied program" perl -e 'print "ran\n"'
t "script with a denied interpreter" a/p
t "script through env" a/e
t "script with another interpreter" a/s
t "ordinary program" /usr/bin/id -u
t "loader" /lib64/ld-linux-x86-64.so.2 /usr/bin/id -u
t "memfd script" python3 -c '
import os
f=os.memfd_create("x"); os.write(f,open("/usr/bin/id","rb").read())
try: os.execve("/proc/self/fd/%d"%f,["id"],{})
except OSError as e: print(e)'
