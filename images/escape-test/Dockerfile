# Escape-test image: the runtime image plus deliberately dangerous bits the
# attacks need, so a "blocked" result means a defence held, not that the
# target was missing. Only used in CI; never list it in production values.
# (An ARG used in a FROM line must be declared before the first FROM.)
ARG RUNTIME_IMAGE=ghcr.io/mella7/agent-sandbox-runtime:0.1.0
FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
COPY images/escape-test/suid-probe.c /src/suid-probe.c
RUN gcc -O2 -static -o /suid-probe /src/suid-probe.c

FROM ${RUNTIME_IMAGE}
USER 0
# A setuid-root binary. With no_new_privs (allowPrivilegeEscalation: false)
# the kernel ignores the setuid bit, so it must still report a non-zero euid.
COPY --from=build /suid-probe /usr/local/bin/suid-probe
RUN chown 0:0 /usr/local/bin/suid-probe && chmod 4755 /usr/local/bin/suid-probe \
 && apt-get update && apt-get install -y --no-install-recommends util-linux procps kmod iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 # keep everything else setuid-free, only the probe is the bait
 && find / -xdev -perm /6000 -type f ! -path /usr/local/bin/suid-probe -exec chmod a-s {} +
USER 65532:65532
