#!/usr/bin/env bash
# Builds build/net with `rattle build --unproved`, which needs no Bazel and
# skips the proofs. Extra arguments go to rattle, such as --watch or -O3.
#
#   RATTLE      the rattle/ folder of a Rattle checkout (default ~/src/rattle/rattle)
#   RATTLE_BIN  the compiler (default $RATTLE/build/rattle)
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
RATTLE=${RATTLE:-$HOME/src/rattle/rattle}
compiler=${RATTLE_BIN:-$RATTLE/build/rattle}
lib=$RATTLE/library

if [[ ! -x $compiler ]]; then
  echo "build.sh: no compiler at $compiler; bootstrap Rattle first, or set RATTLE_BIN" >&2
  exit 1
fi
mkdir -p "$here/build"

# The standard library's crates, each as NAME=ROOT,DEPENDENCY...
standard=(
  "core=$lib/core/src/lib.rt"
  "os=$lib/os/src/lib.rt,core"
  "access=$lib/access/src/lib.rt,core,os"
  "heap=$lib/heap/src/lib.rt,core,access,os"
  "global=$lib/global/src/lib.rt,core"
  "alloc=$lib/alloc/src/lib.rt,core,global"
  "std=$lib/std/src/lib.rt,core,access,alloc,global,heap,os"
)

ours=(
  "wire=$here/crates/wire/src/lib.rt,std"
  "url=$here/crates/url/src/lib.rs,std,wire"
  "http=$here/crates/http/src/lib.rs,std,wire"
  "transport=$here/crates/transport/src/lib.rs,std"
  "tls=$here/crates/tls/src/lib.rs,std,transport"
  "encoding=$here/crates/encoding/src/lib.rs,std"
  "client=$here/crates/client/src/lib.rs,std,url,http,transport,encoding"
  "net=$here/cli/src/main.rs,std,url,http,transport,tls,encoding,client"
)

exec "$compiler" build --unproved \
  --crate-name net --output "$here/build/net" \
  --library-crates core,os,access,heap,global,alloc,std \
  "$@" "${standard[@]}" "${ours[@]}"
