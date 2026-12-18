# 云原生开发 / 编译环境镜像
# 基础镜像沿用 CNB 默认开发环境（含 code-server、sshd、zsh、node 24），
# 在其上补齐 wushang-agent 的 Linux 构建依赖。
FROM cnbcool/default-dev-env:latest

SHELL ["/bin/bash", "-lc"]

ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=C.UTF-8
ENV LANGUAGE=C.UTF-8

RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      build-essential \
      cmake \
      ninja-build \
      pkg-config \
      protobuf-compiler \
      libprotobuf-dev \
      libwebsockets-dev \
      libtomlplusplus-dev \
      libcurl4-openssl-dev \
      libssl-dev \
      libsqlite3-dev \
      libcap-dev \
      libsystemd-dev \
      libgtest-dev \
      zlib1g-dev \
      libargon2-dev \
      zip unzip tar curl wget ca-certificates \
      rsync less vim jq \
 && rm -rf /var/lib/apt/lists/*

# 便于交互式使用（与默认开发环境保持一致）
WORKDIR /workspace