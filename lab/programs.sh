t() { echo "--- $1"; shift; "$@" 2>&1 | head -3; }
mkdir -p ok bad; cp /bin/echo ok/tool; cp /bin/echo bad/tool; printf '#!/bin/sh\necho script\n' | tee bad/s.sh > ok/s.sh; chmod +x */s.sh
t "allowed copy" ok/tool hi
t "other folder" bad/tool hi
t "script elsewhere" bad/s.sh
t "script through sh" sh bad/s.sh
t "through ld.so" /lib64/ld-linux-x86-64.so.2 bad/tool hi
t "memfd" python3 -c '
import os
f=os.memfd_create("x"); os.write(f,open("/bin/echo","rb").read())
try: os.execve("/proc/self/fd/%d"%f,["echo","from memfd"],{})
except OSError as e: print(e)'
t "deleted" python3 -c '
import os
os.system("cp /bin/echo bad/gone"); f=os.open("bad/gone",os.O_RDONLY); os.unlink("bad/gone")
try: os.execve("/proc/self/fd/%d"%f,["echo","from deleted"],{})
except OSError as e: print(e)'
