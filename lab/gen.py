# Writes the policies: separate ones, one with everything, and long lists.
import sys
W='matchBinaries: [{operator: In, values: ["/opt/r/Runner.Worker"], followChildren: true}]'
D='matchActions: [{action: Override, argError: -1}]'
q=lambda l:'['+', '.join('"%s"'%x for x in l)+']'
def policy(name, calls):
    return 'apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: %s}\nspec:\n  options: [{name: disable-kprobe-multi, value: "1"}]\n  kprobes:\n'%name+''.join(calls)
def call(fn,args,sels):
    return '  - call: %s\n    syscall: false\n    args:\n%s    selectors:\n%s'%(fn,''.join('    - {%s}\n'%a for a in args),''.join('    - '+'\n      '.join(s)+'\n' for s in sels))
WS=sys.argv[1]
ALLOW=['/usr/','/opt/',WS+'/','/home/runner/lab/ok/','/home/runner/go/','/home/runner/.cargo/','/home/runner/.rustup/']
def execs(allow, deny):
    return call('security_bprm_creds_for_exec',['index: 0, type: linux_binprm','index: 0, type: uint32, resolve: file.f_inode.i_nlink'],[
      ['matchArgs: [{args: [1], operator: Equal, values: ["0"]}]',W,D],
      ['matchArgs: [{args: [0], operator: Equal, values: %s}]'%q(deny),W,D],
      ['matchArgs: [{args: [0], operator: NotPrefix, values: %s}]'%q(allow),W,D],
    ])
userns=call('security_create_user_ns',['index: 0, type: nop'],[[W,D]])
TOOLS='["/opt/hostedtoolcache/", "/usr/local/bin/"]'
CREDS='["/.npmrc", "/.docker/config.json", "/.netrc", "/.git-credentials", "/.pypirc", "/.m2/settings.xml"]'
files=call('security_file_open',['index: 0, type: file','index: 0, type: uint32, resolve: f_mode'],[
      ['matchArgs: [{args: [0], operator: Prefix, values: %s}, {args: [1], operator: Mask, values: ["2"]}]'%TOOLS,W,D],
      ['matchArgs: [{args: [0], operator: Postfix, values: %s}]'%CREDS,'matchBinaries: [{operator: NotIn, values: ["/usr/local/bin/node", "/usr/bin/git", "/usr/bin/docker"]}]','matchActions: [{action: Post}]'],
      ['matchArgs: [{args: [0], operator: Postfix, values: ["/environ"]}]','matchActions: [{action: Post}]'],
    ])
move=call('security_inode_rename',['index: 1, type: dentry','index: 3, type: dentry'],[
      ['matchArgs: [{args: [0], operator: Prefix, values: %s}]'%TOOLS,W,D],['matchArgs: [{args: [1], operator: Prefix, values: %s}]'%TOOLS,W,D]])
unlink=call('security_inode_unlink',['index: 1, type: dentry'],[['matchArgs: [{args: [0], operator: Prefix, values: %s}]'%TOOLS,W,D]])
box=call('security_bprm_creds_for_exec',['index: 0, type: linux_binprm'],[
      ['matchArgs: [{index: 0, operator: Prefix, values: ["/tmp/"]}]','matchNamespaces: [{namespace: Mnt, operator: NotIn, values: ["host_ns"]}]',D],
      ['matchArgs: [{index: 0, operator: Prefix, values: ["/opt/x/"]}]','matchNamespaces: [{namespace: Mnt, operator: NotIn, values: ["host_ns"]}]','matchActions: [{action: Post}]']])
LD=['/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2']
out={'programs':[execs(ALLOW,LD+['/usr/bin/nc.openbsd'])],'userns':[userns],'files':[files],'move':[move,unlink],'container':[box]}
out['all']=[execs(ALLOW,LD+['/usr/bin/nc.openbsd']),userns,files,move,unlink]
for n in (8,64,512,4000):
    out['list%d'%n]=[execs(['/usr/']+['/opt/folder/number%d/'%i for i in range(n-1)],['/usr/bin/program%d'%i for i in range(n)])]
for k,v in out.items(): open('/root/lab/pol/%s.yaml'%k,'w').write(policy(k,v))
