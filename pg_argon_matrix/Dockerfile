# Reproducible build/test environment for the pg_argon_matrix PostgreSQL
# extension (pgrx). The repo is mounted at /work at runtime (the crate depends on
# the parent `argon-matrix` via `path = ".."`), so this image is just the
# toolchain — no source is COPY'd in.
#
#   # from the argon-matrix repo root:
#   docker build -t pg-argon-matrix -f pg_argon_matrix/Dockerfile .
#   docker run --rm -v "$PWD":/work pg-argon-matrix            # runs the test suite
#   docker run --rm -v "$PWD":/work pg-argon-matrix cargo pgrx install   # build artifact
FROM postgres:16

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        postgresql-server-dev-16 build-essential clang libclang-dev \
        pkg-config libssl-dev git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# PostgreSQL refuses to run as root, and `cargo pgrx test` spins up a temp server,
# so do everything as a non-root user. It also needs write access to the install
# dirs `cargo pgrx install` targets (throwaway in this image).
RUN useradd -m -s /bin/bash dev \
    && chown -R dev:dev /usr/lib/postgresql/16/lib /usr/share/postgresql/16/extension
USER dev
ENV USER=dev
ENV PATH=/home/dev/.cargo/bin:$PATH

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        | sh -s -- -y --profile minimal --default-toolchain stable \
    && rustup component add rustfmt clippy \
    && cargo install cargo-pgrx --version 0.18.1 --locked \
    && cargo pgrx init --pg16 "$(which pg_config)"

WORKDIR /work/pg_argon_matrix
CMD ["cargo", "pgrx", "test", "pg16"]
