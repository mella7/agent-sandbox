# Sandbox runtime image: what agent code runs in.
FROM python:3.13-slim-trixie

RUN apt-get update \
 && apt-get install -y --no-install-recommends bash ca-certificates curl git jq \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir requests==2.32.* \
 # No setuid/setgid binaries at all. no_new_privs already neuters them, this
 # removes the targets as well.
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
 # Writable only through the /tmp emptyDir at runtime; root fs is read-only.
 && mkdir -p /opt/agent-sandbox

COPY runner/runner.py /opt/agent-sandbox/runner.py
RUN python3 -m py_compile /opt/agent-sandbox/runner.py && chmod 0555 /opt/agent-sandbox/runner.py

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1
# The pod spec sets a random high UID; this is only the fallback.
USER 65532:65532
WORKDIR /tmp
ENTRYPOINT ["python3", "-I", "/opt/agent-sandbox/runner.py"]
CMD ["idle"]
