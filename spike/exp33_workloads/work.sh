#!/usr/bin/env bash
# The exp33 workloads, run inside a Sandbox as `developer`: work.sh <workload> <seconds> <seed>.
# Every step is a line in /run/x33/steps.tsv: start, end, exit code, name. What steps print goes to
# ~/.x33-logs on the disk, as a terminal's scrollback or an agent's transcript would.
set -uo pipefail
WORKLOAD=$1 SECONDS_TO_RUN=$2
RANDOM=$3
STARTED=$(date +%s)
DEADLINE=$((STARTED + SECONDS_TO_RUN))
LOGS=$HOME/.x33-logs
mkdir -p "$LOGS" ~/.agent ~/src
export PATH=$HOME/node/bin:$HOME/go/bin:$HOME/gosdk/bin:$HOME/.cargo/bin:$PATH
export CI=1 DEBIAN_FRONTEND=noninteractive GOTOOLCHAIN=local

NODE=v24.23.0 NODE_SHA256=2fc22187ff0f84142061112bb34fa8e1f5161172f0735b8aa98ba45917fa2369
RUST=1.100.1 GO=go1.27.4
RIPGREP=15.2.0 TYPESCRIPT=v6.0.3 DJANGO=5.1 CADDY=v2.11.9 KERNEL=v7.3 LLVM=llvmorg-23.1.7 PLAYWRIGHT=1.56.0
CLAUDE=2.1.334
REGISTRY=public.ecr.aws/docker/library

step() { # <name> <command...>
    local name=$1 from rc
    shift
    from=$(date +%s.%N)
    "$@" >>"$LOGS/$name.log" 2>&1 </dev/null
    rc=$?
    printf '%s\t%s\t%s\t%s\n' "$from" "$(date +%s.%N)" "$rc" "$name" >>/run/x33/steps.tsv
    return $rc
}
left() { [ "$(date +%s)" -lt "$DEADLINE" ]; }
apt_install() { sudo -E apt-get update -q && sudo -E apt-get install -qy --no-install-recommends "$@"; }
clone() { # <repository> <tag> [git options]
    local dir=$HOME/src/${1##*/}
    [ -d "$dir" ] || git clone -q --branch "$2" "${@:3}" "https://github.com/$1" "$dir"
    (cd "$dir" && git config user.name exp33 && git config user.email exp33@example.com && git switch -qc work)
}
get_node() {
    curl -fsSLo /tmp/node.tar.xz "https://nodejs.org/dist/$NODE/node-$NODE-linux-x64.tar.xz" &&
        echo "$NODE_SHA256  /tmp/node.tar.xz" | sha256sum -c && mkdir -p ~/node && tar -xJf /tmp/node.tar.xz -C ~/node --strip-components 1 && rm /tmp/node.tar.xz
}
get_rust() { curl -fsSL https://static.rust-lang.org/rustup/rustup-init.sh | sh -s -- -y -q --profile default --default-toolchain $RUST -c rust-src; }
get_go() { curl -fsSL "https://go.dev/dl/$GO.linux-amd64.tar.gz" | tar -xz -C /tmp && mv /tmp/go ~/gosdk; }

# The time in which a model answers: a transcript grows line by line, nothing else happens.
think() {
    local secs=$((5 + RANDOM % 41)) i
    [ $((RANDOM % 10)) = 0 ] && secs=90
    for ((i = 0; i < secs; i++)); do
        head -c $((300 + RANDOM % 1500)) /dev/urandom | base64 -w0 >>~/.agent/transcript.jsonl
        echo >>~/.agent/transcript.jsonl
        sleep 1
    done
}
# As an agent changes files: each is read whole, changed, written to a new file and renamed.
edit() { # <pattern> <files> <comment mark>
    local file seed=$RANDOM
    git ls-files -- "$1" | shuf -n "$2" --random-source=<(yes "$seed" 2>/dev/null) | while read -r file; do
        python3 - "$file" "$3 exp33 $RANDOM$RANDOM" <<'EOF'
import os, sys
path, line = sys.argv[1:]
text = open(path, encoding="utf-8", errors="surrogateescape").read()
with open(path + ".tmp", "w", encoding="utf-8", errors="surrogateescape") as f:
    f.write(text.rstrip("\n") + "\n" + line + "\n")
    f.flush()
    os.fsync(f.fileno())
os.replace(path + ".tmp", path)
EOF
    done
}
look() { git status -s; git diff --stat; git log --oneline -20; git grep -n TODO >/tmp/todo; head -200 /tmp/todo; }
commit() { git add -A && git commit -qm "exp33 $RANDOM"; }

common_setup() {
    [ -d ~/node ] && return
    step apt_tools apt_install python3-venv pkg-config libssl-dev ripgrep
    step get_node get_node
    step get_rust get_rust
    step clone_ripgrep clone BurntSushi/ripgrep $RIPGREP
    step clone_typescript clone microsoft/TypeScript $TYPESCRIPT --depth 1
    step clone_django clone django/django $DJANGO --depth 200
}
setup_agent() {
    common_setup
    step get_go get_go
    step clone_caddy clone caddyserver/caddy $CADDY
}
agent_rust() {
    cd ~/src/ripgrep || return
    step rust_look look
    step rust_edit edit '*.rs' 12 //
    step cargo_check cargo check
    think
    step rust_edit edit '*.rs' 6 //
    step cargo_test cargo test --workspace --lib --bins
    step git_commit commit
}
agent_ts() { # <iteration>
    cd ~/src/TypeScript || return
    if [ $(($1 % 8)) = 5 ]; then rm -rf node_modules; fi
    [ -d node_modules ] || step npm_ci npm ci --no-audit --no-fund
    step ts_look look
    step ts_edit edit 'src/compiler/*.ts' 10 //
    step ts_build npx hereby local
    think
    step ts_tests npx hereby runtests --tests=tests/cases/compiler/a --light=true
    step git_commit commit
}
python_env() {
    step venv python3 -m venv ~/venv
    step pip_install ~/venv/bin/pip install -q -e ~/src/django -r ~/src/django/tests/requirements/py3.txt numpy==2.5.5 pandas==3.1.2 scikit-learn==1.9.1
}
agent_py() { # <iteration>
    cd ~/src/django || return
    if [ $(($1 % 8)) = 6 ]; then rm -rf ~/venv; fi
    [ -d ~/venv ] || python_env
    step py_look look
    step py_edit edit 'django/*.py' 15 '#'
    think
    step py_tests env -C tests ~/venv/bin/python runtests.py --parallel 2 forms_tests model_fields queries admin_views
    step git_commit commit
}
agent_go() {
    cd ~/src/caddy || return
    step go_look look
    step go_edit edit '*.go' 10 //
    step go_build go build ./...
    think
    step go_tests go test ./modules/caddyhttp/... ./caddyconfig/...
    step git_commit commit
}
agent_git() {
    cd ~/src/ripgrep || return
    step git_worktree git worktree add -q ~/src/wt-$RANDOM HEAD
    step git_switch git switch -qc "side-$RANDOM" HEAD~1
    step git_merge git merge -q work -m merge || git merge --abort
    step git_switch git switch -q work
    step git_gc git gc -q
    step remove_worktrees bash -c 'rm -rf ~/src/wt-*; git worktree prune'
}
agent() {
    setup_agent
    local i=0
    while left; do
        i=$((i + 1))
        agent_rust
        think
        left && agent_ts $i
        think
        left && agent_py $i
        think
        left && agent_go
        think
        left && agent_git
    done
    # What an agent leaves running when its person goes away.
    cd ~/src/TypeScript || return
    tmux new -ds dev 'npx tsc -p src/compiler --noEmit --watch'
    tmux new -ds shell
}

# The VS Code server is started over SSH by the host; this only prepares what it opens.
vscode_setup() {
    common_setup
    cd ~/src/TypeScript && step npm_ci npm ci --no-audit --no-fund
    python_env
    touch /run/x33/ready
}
# An agent's CLI that nobody logged in to, at its first screen: the memory of its program, no more.
claude_at_rest() {
    step claude_install npm install -g --no-audit --no-fund @anthropic-ai/claude-code@$CLAUDE
    tmux new -ds claude "cd ~/src/ripgrep && claude"
}

docker_app() { # <name>: what `docker build` is given, all of it written here
    mkdir -p ~/src/$1 && cd ~/src/$1 || return
    case $1 in
    web)
        cat >package.json <<'EOF'
{"name":"web","version":"1.0.0","private":true,"scripts":{"build":"tsc --outDir dist src/index.ts --esModuleInterop --skipLibCheck && webpack --mode production --entry ./dist/index.js --target node -o bundle"},
 "dependencies":{"express":"4.21.2","lodash":"4.17.21","typescript":"5.9.3","webpack":"5.102.1","webpack-cli":"6.0.1","@types/node":"22.18.0","@types/express":"4.17.23","next":"15.5.6","react":"19.2.0","react-dom":"19.2.0"}}
EOF
        mkdir -p src
        echo 'import express from "express"; import _ from "lodash"; express().get("/", (_q, r) => { r.send(_.range(100).join()); }).listen(8000);' >src/index.ts
        printf 'FROM %s/node:22\nWORKDIR /app\nCOPY package.json .\nRUN npm install --no-audit --no-fund\nCOPY . .\nRUN npm run build\nCMD ["node","bundle/main.js"]\n' $REGISTRY >Dockerfile
        ;;
    api)
        printf 'flask==3.1.2\npandas==3.1.2\nnumpy==2.5.5\nscikit-learn==1.9.1\npsycopg[binary]==3.2.12\n' >requirements.txt
        echo 'import flask, pandas; app = flask.Flask(__name__); app.route("/")(lambda: pandas.DataFrame({"a": range(9)}).to_json())' >app.py
        printf 'FROM %s/python:3.12\nWORKDIR /app\nCOPY requirements.txt .\nRUN pip install -q -r requirements.txt\nCOPY . .\nCMD ["flask","--app","app","run","-h","0.0.0.0","-p","8000"]\n' $REGISTRY >Dockerfile
        ;;
    tool)
        [ -f main.go ] || printf 'package main\nimport ("net/http";"golang.org/x/net/html")\nfunc main(){ http.ListenAndServe(":8000", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request){ html.Parse(r.Body); w.Write([]byte("ok")) })) }\n' >main.go
        printf 'FROM %s/golang:1.25 AS build\nWORKDIR /src\nCOPY main.go .\nRUN go mod init example.com/exp33 && go mod tidy && CGO_ENABLED=0 go build -o /tool .\nFROM %s/debian:trixie-slim\nCOPY --from=build /tool /tool\nCMD ["/tool"]\n' $REGISTRY $REGISTRY >Dockerfile
        ;;
    esac
}
docker_round() {
    local name
    for name in web api tool; do
        docker_app $name
        case $name in web) echo "// $RANDOM" >>src/index.ts ;; api) echo "# $RANDOM" >>app.py ;; tool) echo "// $RANDOM" >>main.go ;; esac
        step docker_build_$name docker build -q -t exp33-$name .
        docker rm -f $name >/dev/null 2>&1
        step docker_run_$name docker run -d --name $name exp33-$name
        sleep 5
        step docker_up_$name bash -c "[ \$(docker inspect -f '{{.State.Running}}' $name) = true ]"
        think
    done
}
docker_work() {
    step docker_ready bash -c 'for i in $(seq 60); do docker info >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1'
    mkdir -p ~/src/stack && cd ~/src/stack || return
    cat >compose.yaml <<EOF
services:
  db: {image: "$REGISTRY/postgres:17", environment: {POSTGRES_PASSWORD: x}, volumes: ["db:/var/lib/postgresql/data"], healthcheck: {test: ["CMD", "pg_isready", "-U", "postgres"], interval: 3s, retries: 40}}
  cache: {image: "$REGISTRY/redis:7", command: ["redis-server", "--appendonly", "yes"], volumes: ["cache:/data"]}
volumes: {db: {}, cache: {}}
EOF
    # The public registry refuses a pull now and then.
    step docker_pull bash -c "for i in node:22 python:3.12 golang:1.25 debian:trixie-slim postgres:17 redis:7; do for n in 1 2 3 4 5 6; do docker pull -q $REGISTRY/\$i && break; sleep 15; done; done"
    step compose_up docker compose up -d --wait
    sleep 10
    step pgbench_init docker compose exec -T db pgbench -U postgres -i -s 30 postgres
    while left; do
        docker_round
        cd ~/src/stack || return
        step pgbench docker compose exec -T db pgbench -U postgres -c 4 -j 2 -T 60 postgres
        step redis_bench docker compose exec -T cache redis-benchmark -q -n 100000 -d 512 -t set,lpush -r 50000
        think
        # A day's work of data: more tables, dropped and made again.
        step sql_load docker compose exec -T db psql -U postgres -qc "DROP TABLE IF EXISTS big; CREATE TABLE big AS SELECT i, md5(i::text) AS a, repeat(md5((i*7)::text), 4) AS b FROM generate_series(1, 1000000) i; CREATE INDEX ON big(a);"
    done
}

kernel() {
    step apt_tools apt_install flex bison bc libelf-dev libssl-dev
    step clone_kernel clone torvalds/linux $KERNEL --depth 1
    cd ~/src/linux || return
    step kernel_config make defconfig
    step kernel_build timeout "$SECONDS_TO_RUN" make -j2
    while left; do
        step kernel_edit edit 'fs/ext4/*.c' 10 //
        step kernel_edit edit 'net/ipv4/*.c' 10 //
        step kernel_again make -j2
        think
        step kernel_header edit 'include/net/tcp.h' 1 //
        step kernel_again make -j2
        step git_commit commit
        think
    done
}
llvm() {
    step apt_tools apt_install cmake ninja-build lld
    step clone_llvm clone llvm/llvm-project $LLVM --depth 1
    cd ~/src/llvm-project || return
    step llvm_config cmake -S llvm -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DLLVM_TARGETS_TO_BUILD=X86 -DLLVM_USE_LINKER=lld -DLLVM_PARALLEL_LINK_JOBS=1 -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_BENCHMARKS=OFF
    step llvm_build timeout "$SECONDS_TO_RUN" ninja -C build -j2 llc opt
    while left; do
        step llvm_edit edit 'llvm/lib/Target/X86/*.cpp' 6 //
        step llvm_again ninja -C build -j2 llc opt
        think
    done
}
browser() {
    step get_node get_node
    mkdir -p ~/src/pw && cd ~/src/pw || return
    step clone_playwright git clone -q --depth 1 --filter=blob:none --sparse --branch v$PLAYWRIGHT https://github.com/microsoft/playwright repo
    step sparse git -C repo sparse-checkout set examples/todomvc
    cd repo/examples/todomvc || return
    step npm_install npm install --no-audit --no-fund @playwright/test@$PLAYWRIGHT
    step playwright_install npx playwright install --with-deps chromium
    while left; do
        step playwright_test timeout 600 npx playwright test --project=chromium --workers=2 --trace=on --reporter=html
        think
    done
}
apt_work() {
    step apt_update sudo -E apt-get update -q
    step apt_upgrade sudo -E apt-get -qy upgrade
    local set
    for set in "postgresql postgresql-contrib" "openjdk-21-jdk-headless maven" "golang clang lldb" "nodejs npm" "ffmpeg imagemagick" \
        "texlive-latex-base" "redis-server nginx" "php-cli composer" "python3-numpy python3-scipy python3-pandas"; do
        # shellcheck disable=SC2086
        step apt_install sudo -E apt-get -qy install $set
        sleep 20
    done
    step apt_remove sudo -E apt-get -qy purge texlive-latex-base ffmpeg
    step apt_autoremove sudo -E apt-get -qy autoremove
    step apt_clean sudo apt-get clean
}
idle() { :; }

case $WORKLOAD in
agent) agent ;;
vscode) vscode_setup ;;
both)
    vscode_setup
    claude_at_rest
    DEADLINE=$(($(date +%s) + SECONDS_TO_RUN))
    agent
    ;;
docker) docker_work ;;
kernel) kernel ;;
llvm) llvm ;;
browser) browser ;;
apt) apt_work ;;
idle) idle ;;
esac
touch /run/x33/done
