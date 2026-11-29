FROM python:3.13-slim-trixie AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
COPY runner ./runner
COPY sdk/python ./sdk/python
RUN pip install --no-cache-dir --prefix=/install . "./sdk/python[mcp]"

FROM python:3.13-slim-trixie AS hubble
ARG HUBBLE_VERSION=v1.20.4
ARG TARGETARCH=amd64
ADD https://github.com/cilium/hubble/releases/download/${HUBBLE_VERSION}/hubble-linux-${TARGETARCH}.tar.gz /tmp/hubble.tgz
ADD https://github.com/cilium/hubble/releases/download/${HUBBLE_VERSION}/hubble-linux-${TARGETARCH}.tar.gz.sha256sum /tmp/hubble.tgz.sha256sum
RUN cd /tmp && echo "$(cut -d' ' -f1 hubble.tgz.sha256sum)  hubble.tgz" | sha256sum -c - && tar xzf hubble.tgz -C /usr/local/bin hubble

FROM python:3.13-slim-trixie
COPY --from=build /install /usr/local
COPY --from=hubble /usr/local/bin/hubble /usr/local/bin/hubble
COPY runner/runner.py /opt/agent-sandbox/runner.py
USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT []
CMD ["agent-sandbox-server"]
