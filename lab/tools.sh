rm -rf ~/lab; mkdir ~/lab; cd ~/lab; export PATH=$(ls -d /opt/hostedtoolcache/go/*/x64/bin | tail -1):$HOME/.cargo/bin:$PATH
b() { n=$1; shift; s=$(date +%s%N); if out=$(timeout 90 bash -c "mkdir -p '$n' && cd '$n' && $1" 2>&1); then r=ok; else r=FAILED; fi; echo "$n: $r, $(( ($(date +%s%N)-s)/1000000 )) ms"; [ $r = ok ] || echo "$out" | tail -3 | cut -c1-200; }
{
b npx "npm init -y && npm i esbuild typescript && npx esbuild --version && npx tsc --version" &
b venv "python3 -m venv v && v/bin/pip install -q requests cffi && v/bin/python -c 'import cffi'" &
b "go run" "go mod init x && printf 'package main\nfunc main(){}' > m.go && go run . && go build -o m . && ./m" &
b cargo "cargo init --name x && cargo run" &
wait
b playwright "npm init -y && npm i playwright && npx playwright install chromium && node -e 'require(\"playwright\").chromium.launch().then(b=>b.close())'" &
b dotnet "dotnet new console && dotnet run" &
b bun "npm init -y && npm i bun deno && npx bun --version && npx deno --version" &
b pyinstaller "python3 -m venv v && v/bin/pip install -q pyinstaller && echo 'print(1)' > a.py && v/bin/pyinstaller -F a.py && dist/a" &
wait
b chrome "google-chrome --headless --disable-gpu --user-data-dir=\$PWD --dump-dom about:blank"
b java "echo 'class A{public static void main(String[] a){}}' > A.java && javac A.java && java A && mvn -v && gradle --version"
b cloud "aws --version && az version && gh --version && gcloud --version && kubectl version --client && helm version"
b ruby "ruby -e 1 && gem --version && php -v && perl -e 1"
b cmake "printf 'project(x C)\nadd_executable(x a.c)' > CMakeLists.txt && echo 'int main(){return 0;}' > a.c && cmake . && make && ./x"
b swift "swift --version"
b docker "printf 'FROM alpine:3\nRUN echo hi > /x\n' | docker build -q - && docker run --rm alpine:3 true && docker compose version"
}
