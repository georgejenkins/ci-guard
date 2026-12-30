#!/usr/bin/env bash
# Prints how this runner is set up. Logs are public, so nothing but names,
# addresses and paths may be printed from GitHub's own files.
exec 2>&1
echo "== runner"
for d in /home/runner/actions-runner/cached/*/externals /home/runner/actions-runner/*/externals; do [ -e "$d" ] && { echo "$d -> $(readlink -f "$d")"; namei -l "$d"; }; done
echo "== DNS"
grep -v '^#' /etc/resolv.conf; ls -l /etc/resolv.conf; grep -v '^#' /run/systemd/resolve/resolv.conf
echo "== GitHub's own programs"
ls -la /opt/hca
sudo ss -lntup | sed 's/,fd=[0-9]*//g' | grep -v "127.0.0.5[34]%lo"
python3 - <<'P'
import glob, json, re
host = r'[a-z*][a-z0-9*-]{0,40}(\.[a-z0-9*-]{1,40})+(:\d+)?'
safe = re.compile(rf'^(-{{1,2}}[a-z-]{{1,30}}|(/[a-z0-9_.-]{{1,30}})+|{host}|(\d+\.){{3}}\d+(/\d+|:\d+)?|https?://{host}/?)$')
secret = re.compile(r'[a-f0-9]{16}|eyj|gh[a-z]_', re.I)
def show(v):
    if isinstance(v, dict): return {k: show(x) for k, x in v.items()}
    if isinstance(v, list): return [show(x) for x in v][:40]
    if isinstance(v, str): return v if len(v) < 80 and safe.match(v) and not secret.search(v) else f'<{len(v)} characters>'
    return v
for f in glob.glob('/opt/hca/*.json'):
    try: print(f, json.dumps(show(json.load(open(f))), indent=1))
    except Exception as e: print(f, type(e).__name__)
for f in glob.glob('/proc/[0-9]*/cmdline'):
    try: a = open(f).read().split('\0')
    except OSError: continue
    if a[0].startswith('/opt/hca/'):
        uid = open(f.replace('cmdline', 'status')).read().split('Uid:')[1].split()[0]
        print('uid', uid, [show(x) for x in a if x])
P
echo "== firewall"
sudo nft list ruleset | grep -v "^#" | grep -n -i -E "table|chain|dnat|redirect|tproxy|skuid|dport" | head -60
echo "== names"
for n in github.com api.github.com codeload.github.com uploads.github.com results-receiver.actions.githubusercontent.com ghcr.io; do
  echo "$n: $(dig +short +time=3 "$n" | tr '\n' ' ') | from the VM's own server: $(dig +short +time=3 @"$(awk '/^nameserver/{print $2; exit}' /run/systemd/resolve/resolv.conf)" "$n" | tr '\n' ' ')"
done
ip="$(dig +short +time=3 @"$(awk '/^nameserver/{print $2; exit}' /run/systemd/resolve/resolv.conf)" api.github.com | tail -1)"
curl -sS -m 10 -o /dev/null -w 'api.github.com: %{http_code} from %{remote_ip}\n' https://api.github.com/zen
curl -sS -m 10 -o /dev/null -w 'api.github.com, directly: %{http_code} from %{remote_ip}\n' --resolve "api.github.com:443:$ip" https://api.github.com/zen
exit 0
