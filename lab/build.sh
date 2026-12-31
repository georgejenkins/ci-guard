cd $1; export PATH=$(ls -d /opt/hostedtoolcache/go/*/x64/bin | tail -1):$HOME/.cargo/bin:$PATH
b() { n=$1; shift; s=$(date +%s%N); if out=$("$@" 2>&1); then r=ok; else r=FAILED; fi; echo "$n: $r, $(( ($(date +%s%N)-s)/1000000 )) ms"; [ $r = ok ] || echo "$out" | grep -iE "permitted|error|sandbox|denied" | head -4 | cut -c1-220; }
b "npm" bash -c "cd action && npm ci --no-audit --no-fund && npm test"
b "go build" go build ./...
b "go test" go test ./internal/policy
b "python venv" bash -c "python3 -m venv ~/lab/v && ~/lab/v/bin/pip install -q requests && ~/lab/v/bin/python -c 'import requests'"
b "npx" bash -c "cd ~/lab && npm init -y && npm i esbuild && npx esbuild --version"
b "cargo" bash -c "cd ~/lab && cargo new hello && cd hello && cargo run"
b "gcc" bash -c "cd ~/lab && echo 'int main(){return 0;}' > a.c && gcc a.c -o a && ./a"
b "configure" bash -c 'cd /tmp && echo "int main(){return 0;}" > conftest.c && gcc conftest.c -o conftest && ./conftest'
b "chrome" timeout 30 google-chrome --headless --disable-gpu --user-data-dir=$HOME/lab/chrome --dump-dom about:blank
b "docker build" bash -c 'printf "FROM alpine:3\nRUN echo hi > /x\n" | docker build -q -'
b "git clone" bash -c "rm -rf ~/lab/c; git clone -q . ~/lab/c"
b "java" bash -c "cd ~/lab && echo 'class A{public static void main(String[] a){}}' > A.java && javac A.java && java A"
b "dotnet" bash -c "dotnet --version"
