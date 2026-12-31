W='matchBinaries: [{operator: In, values: ["/opt/r/Runner.Worker"], followChildren: true}]'
D='matchActions: [{action: Override, argError: -1}]'
P='''apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: %s}
spec:
  options: [{name: disable-kprobe-multi, value: "1"}]
  kprobes:
  - call: security_bprm_check
    syscall: false
    args: [{index: 0, type: linux_binprm}, {index: 0, type: uint32, resolve: file.f_inode.i_nlink}]
    selectors:
'''
HIDDEN='''    - matchArgs: [{args: [1], operator: Equal, values: ["0"]}]
      %s
      %s
    - matchArgs: [{args: [0], operator: Equal, values: ["/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"]}]
      %s
      %s
'''%(W,D,W,D)
DENY='''    - matchArgs: [{args: [0], operator: Prefix, values: ["/usr/bin/perl"]}]
      %s
      %s
'''%(W,D)
open('/root/lab/pol/hidden.yaml','w').write(P%'hidden'+HIDDEN)
open('/root/lab/pol/deny.yaml','w').write(P%'deny'+HIDDEN+DENY)
