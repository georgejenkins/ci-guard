import subprocess,time,sys,os
def exec_(n):
    t=time.time()
    for _ in range(n): subprocess.run(["/bin/true"])
    return (time.time()-t)/n*1e6
def open_(n):
    t=time.time()
    for _ in range(n): os.close(os.open("/etc/hostname",os.O_RDONLY))
    return (time.time()-t)/n*1e6
def fork(n):
    t=time.time(); subprocess.run(["/opt/r/Runner.Worker","-c","for i in $(seq %d); do /bin/true; done"%n]); return (time.time()-t)/n*1e6
e=min(exec_(1000) for _ in range(3)); o=min(open_(50000) for _ in range(3)); f=min(fork(1000) for _ in range(3))
print("%-20s start a program %.0f µs, from a job %.0f µs, open a file %.2f µs"%(sys.argv[1],e,f,o))
