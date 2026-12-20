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

# Rattle's verified zlib (examples/zlib), for --compressed.
zlib="$RATTLE/examples/zlib"
zlib_crates=(
  "format=$zlib/format/src/lib.rt,std,core"
  "lemmas=$zlib/lemmas/src/lib.rt,std,core,format"
  "bytes=$zlib/bytes/src/lib.rt,std,core,format,lemmas"
  "common=$zlib/common/src/lib.rt,std,core,bytes,format,lemmas"
  "blocks=$zlib/blocks/src/lib.rt,std,core,bytes,common,format,lemmas"
  "deflate=$zlib/deflate/src/lib.rt,std,core,blocks,bytes,common,lemmas"
  "inflate=$zlib/inflate/src/lib.rt,std,core,bytes,common,format,lemmas"
  "codec=$zlib/variants/faster/src/lib.rt,std,core,common,deflate,inflate"
  "checksum=$RATTLE/third_party/adler2/checksum/src/lib.rt,std,core,format,lemmas"
  "zip=$zlib/zip/src/lib.rt,std,core,codec,bytes,common,format,lemmas,checksum"
)

ours=(
  "wire=$here/crates/wire/src/lib.rt,std,core"
  "url=$here/crates/url/src/lib.rs,std,core,wire"
  "http=$here/crates/http/src/lib.rs,std,core,wire"
  "transport=$here/crates/transport/src/lib.rs,std,core"
  "tls=$here/crates/tls/src/lib.rs,std,core,transport"
  "gzip=$here/crates/gzip/src/lib.rt,std,core,codec,common,format"
  "encoding=$here/crates/encoding/src/lib.rs,std,core,gzip,zip"
  "client=$here/crates/client/src/lib.rs,std,core,url,http,transport,encoding"
  "net=$here/cli/src/main.rs,std,core,url,http,transport,tls,encoding,client"
)

exec "$compiler" build --unproved \
  --crate-name net --output "$here/build/net" \
  --library-crates core,os,access,heap,global,alloc,std \
  "$@" "${standard[@]}" "${zlib_crates[@]}" "${ours[@]}"
