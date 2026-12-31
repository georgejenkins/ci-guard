import json,collections,re
n=0; c=collections.Counter(); tree=collections.Counter()
for l in open('/root/lab/ev.json'):
    l=l.lstrip('\0')
    if not l.strip(): continue
    e=json.loads(l)
    if 'process_exec' not in e: continue
    p=e['process_exec']['process']
    if 'execve' not in p.get('flags',''): continue
    n+=1; c[p['binary']]+=1; tree[(e['process_exec'].get('parent',{}).get('binary'),p['binary'])]+=1
print(n,'programs started,',len(c),'different')
for b,k in sorted(c.items()): print(k,re.sub(r'go-build\d+','go-build#',b))
