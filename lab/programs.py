import json,collections,re
seen=set(); c=collections.Counter(); n=0; kids={}
for l in open('/root/lab/ev.json'):
    l=l.lstrip('\0')
    if not l.strip(): continue
    e=json.loads(l)
    if 'process_exec' not in e: continue
    p=e['process_exec']['process']; par=e['process_exec'].get('parent',{})
    if p['binary']=='/opt/r/Runner.Worker' or par.get('exec_id') in seen: seen.add(p['exec_id'])
    else: continue
    if 'execve' not in p.get('flags',''): continue
    n+=1; c[p['binary']]+=1
norm=collections.Counter()
for b,k in c.items():
    b=re.sub(r'go-build\d+','go-build*',b); b=re.sub(r'/v?\d+(\.\d+)+[^/]*','/*',b); b=re.sub(r'golang.org/toolchain@[^/]+','golang.org/toolchain@*',b)
    norm[b]+=k
print(n,'programs started by the job,',len(c),'different,',len(norm),'without versions')
f=collections.Counter()
for b,k in norm.items():
    f['/'.join(b.split('/')[:4])]+=1
for b,k in f.most_common(): print(k,b)
