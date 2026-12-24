# 云原生开发 / 编译环境镜像
# 基础镜像沿用 CNB 默认开发环境（含 code-server、sshd、zsh、node 24），
# 在其上补齐 wushang-agent 的 Linux 构建依赖。
# 基础镜像按 digest 固定，避免上游 latest 漂移导致构建环境不可复现。
# 刷新方式：docker buildx imagetools inspect cnbcool/default-dev-env:latest
FROM cnbcool/default-dev-env@sha256:b6ca7c88d9c399fb6edfb6bb65ae29650eabfad43a2618ea2c418fb7d825117e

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