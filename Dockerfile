# syntax=docker/dockerfile:1
FROM debian:bookworm-slim AS dependencies
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl git python3 unzip zip zstd \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work/net
COPY .bazelversion ./
RUN version=$(cat .bazelversion) && \
    curl -fsSL --retry 3 "https://releases.bazel.build/$version/release/bazel-$version-linux-x86_64" -o /usr/local/bin/bazel && \
    echo '7f775b54bbec487efaf0f49ccda1d2ed02cd34f582edfdd6aeeec76e39ef585c  /usr/local/bin/bazel' | sha256sum -c - && \
    chmod +x /usr/local/bin/bazel

# MODULE.bazel resolves the compiler's Bazel rules relative to /work/net.
# Verify both the community archive and the independently reproduced compiler.
WORKDIR /work/src/rattle
RUN revision=3237c1496bb7566637d2bacf51c67d8c984d4e56 && \
    git init -q && git fetch -q --depth=1 https://github.com/anthropics/rattle.git "$revision" && \
    git checkout -q --detach "$revision" && \
    curl -fsSL --retry 3 https://github.com/CS21B043/rattle-bench/releases/download/rattle-3237c1496/rattle-3237c1496-x86_64-linux.tar.zst -o /tmp/compiler.tar.zst && \
    echo '05c736b843a8db2713e532f3c047bb35ba4d3f7d05e24341dc5c36dc4b74af8d  /tmp/compiler.tar.zst' | sha256sum -c - && \
    mkdir -p rattle/build && \
    tar --zstd -xOf /tmp/compiler.tar.zst rattle-3237c1496-x86_64-linux/rattle > rattle/build/rattle && \
    echo 'f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  rattle/build/rattle' | sha256sum -c - && \
    chmod +x rattle/build/rattle && rm /tmp/compiler.tar.zst

WORKDIR /work/net
COPY .bazelrc MODULE.bazel BUILD.bazel ./
# rustls and the crates under it, which crate_universe fetches by this lock.
COPY crates/rustls/shim/BUILD.bazel crates/rustls/shim/Cargo.toml crates/rustls/shim/Cargo.lock crates/rustls/shim/
# Store proof results in a normal layer. BuildKit's GitHub cache does
# not export cache mounts. Source edits reuse this layer and Bazel checks
# the action keys before using its outputs.
RUN bazel --batch build --jobs=4 @rattle//library/std:std @rattle//bazel:checked_linux_logic @crates//:rustls

FROM dependencies AS verify
COPY cli/ cli/
COPY crates/ crates/
# Lemmas translated from Lean (dalekfield, vgpoly) that field and poly1305 use.
COPY third_party/ third_party/
# Bazel test builds all matching targets, including the verified CLI.
RUN bazel --batch test --jobs=4 --test_output=all //... && \
    install -m 755 bazel-bin/cli/net /net

# net links glibc dynamically (rustc links its image, for rustls), and
# needs a CA bundle for https://.
FROM debian:bookworm-slim
COPY --from=dependencies /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=verify /net /net
USER 65534:65534
ENTRYPOINT ["/net"]
