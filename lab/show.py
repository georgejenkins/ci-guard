import os
SHOWEXEC=os.environ.get("SHOWEXEC")
import json,collections
c=collections.OrderedDict()
def val(a):
    for k,v in a.items():
        if k=='label': continue
        if isinstance(v,dict): return v.get('path') or v.get('Path') or v.get('name') or json.dumps(v)[:160]
        return v
for l in open('/root/lab/ev.json'):
    l=l.lstrip('\0')
    if not l.strip(): continue
    e=json.loads(l)
    for k in ('process_kprobe','process_lsm','process_exec'):
        if k not in e: continue
        x=e[k]; p=x['process']
        if k=='process_exec':
            if 'execve' not in p.get('flags',''): continue
            key=('EXEC',p['binary'],p.get('arguments','')[:60],json.dumps(p.get('binary_properties',{}))[:260],x.get('parent',{}).get('binary'))
            if not SHOWEXEC or not p.get('cwd','').startswith('/home/runner/lab'): continue
        else:
            key=(x['policy_name'],x['function_name'],p['binary'],p.get('arguments','')[:50],str([val(a) for a in x.get('args',[])]),x.get('action','').replace('KPROBE_ACTION_',''),x.get('ima_hash','')[:30])
        c[key]=c.get(key,0)+1
for k,n in c.items(): print(n,*k,sep=' | ')
