# syntax=docker/dockerfile:1.7

FROM debian:trixie-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        clang-19 \
        cmake \
        curl \
        git \
        libclang-19-dev \
        lld-19 \
        llvm-19-dev \
        meson \
        ninja-build \
        pkg-config \
        python3 \
        xz-utils \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

RUN update-alternatives --install /usr/bin/clang clang /usr/bin/clang-19 100 \
    && update-alternatives --install /usr/bin/clang++ clang++ /usr/bin/clang++-19 100 \
    && update-alternatives --install /usr/bin/ld.lld ld.lld /usr/bin/ld.lld-19 100 \
    && update-alternatives --install /usr/bin/llvm-config llvm-config /usr/bin/llvm-config-19 100

RUN git clone --depth 1 --branch v5.03c https://github.com/AFLplusplus/AFLplusplus.git /tmp/AFLplusplus \
    && make -C /tmp/AFLplusplus -j"$(nproc)" all LLVM_CONFIG=llvm-config-19 \
    && make -C /tmp/AFLplusplus install \
    && rm -rf /tmp/AFLplusplus

ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        | sh -s -- -y --profile minimal --default-toolchain 1.94.1

WORKDIR /src
COPY . .
RUN cargo build --release -p redzone

FROM debian:trixie-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        autoconf \
        automake \
        autopoint \
        binutils \
        build-essential \
        ca-certificates \
        clang \
        clang-19 \
        cmake \
        gdb \
        git \
        libclang-19-dev \
        libgcc-s1 \
        libstdc++6 \
        libtool \
        lld-19 \
        llvm-19 \
        meson \
        ninja-build \
        pkg-config \
        util-linux \
        zlib1g \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/* \
    && update-alternatives --install /usr/bin/clang clang /usr/bin/clang-19 100 \
    && update-alternatives --install /usr/bin/clang++ clang++ /usr/bin/clang++-19 100 \
    && update-alternatives --install /usr/bin/ld.lld ld.lld /usr/bin/ld.lld-19 100 \
    && ln -sf /usr/bin/llvm-symbolizer-19 /usr/local/bin/llvm-symbolizer

COPY --from=builder /usr/local/bin/afl-* /usr/local/bin/
COPY --from=builder /usr/local/lib/afl /usr/local/lib/afl
COPY --from=builder /src/target/release/redzone /usr/local/bin/redzone

RUN useradd -m -u 10001 -s /bin/sh redzone \
    && mkdir -p /work \
    && chown redzone:redzone /work

ENV LIBCLANG_PATH=/usr/lib/llvm-19/lib
ENV PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin

WORKDIR /work
USER redzone

ENTRYPOINT ["redzone"]
CMD ["--help"]
