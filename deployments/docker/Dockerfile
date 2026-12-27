# MonoOps in a container: the binaries and the interface of a release archive
# on Debian, for journalctl. Build context: the directory of the archives.
#
#   scripts/release/build.sh 3.3.0 dist
#   docker build -f deployments/docker/Dockerfile --build-arg VERSION=3.3.0 dist
#
# compose.yaml, beside this file, says how to run it.

FROM scratch AS release
ARG VERSION
ARG TARGETARCH
ADD monoops_${VERSION}_linux_${TARGETARCH}.tar.gz /

# Dated tag and digest: the same base for every build of a version.
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG VERSION
ARG TARGETARCH
LABEL org.opencontainers.image.title="MonoOps" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/alexandrebouttierdev/monoops"

# systemd is there for journalctl alone: no service runs in the container.
# monoops (10001) and monoops-docker-proxy (10002) share the group of the
# proxy socket and nothing else; a volume takes the owner of its directory.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates systemd \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 monoops \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin monoops \
 && useradd --uid 10002 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin monoops-docker-proxy \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/monoops \
 && install -d -o 10002 -g 10001 -m 0750 /run/monoops-docker-proxy \
 && install -d -m 0755 /host

COPY --from=release /monoops_${VERSION}_linux_${TARGETARCH}/bin/monoops /monoops_${VERSION}_linux_${TARGETARCH}/bin/monoops-docker-proxy /usr/local/bin/
COPY --from=release /monoops_${VERSION}_linux_${TARGETARCH}/frontend/dist /opt/monoops/frontend/dist

# host_root: the machine is mounted there, read-only.
ENV MONOOPS_HOST_ROOT=/host \
    MONOOPS_DATABASE_PATH=/var/lib/monoops/monoops.db \
    MONOOPS_WEB_ROOT=/opt/monoops/frontend/dist \
    MONOOPS_SECRETS_KEY_FILE=/run/secrets/monoops-secrets-key

WORKDIR /opt/monoops
USER 10001:10001
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 CMD ["/usr/local/bin/monoops", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/monoops"]
