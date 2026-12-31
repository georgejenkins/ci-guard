cp /usr/bin/python3 py; python3 -c '
import os
f=os.memfd_create("x"); os.write(f,open("/usr/bin/python3","rb").read()); os.execve("/proc/self/fd/%d"%f,["py","-c","print(1)"],{})'
python3 -c '
import os
f=os.open("py",os.O_RDONLY); os.unlink("py"); os.execve("/proc/self/fd/%d"%f,["py","-c","print(2)"],{})'
cp /usr/bin/python3 /dev/shm/py; /dev/shm/py -c 'print(3)'; rm /dev/shm/py
