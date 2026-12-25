.PHONY: dev test lint local kind escape seccomp proto bench render chart clean

PY ?= python3
URL ?= http://localhost:8080
TOKEN ?= ci-token-0123456789abcdef0123

dev:
	$(PY) -m pip install -e ".[dev]" "./sdk/python[mcp]" cel-python matplotlib

lint:
	ruff check src runner tests escape-tests sdk bench demo

test: lint
	helm template agent-sandbox deploy/helm/agent-sandbox -f deploy/ci/values-ci.yaml > /tmp/agent-sandbox-rendered.yaml
	AGENT_SANDBOX_RENDERED=/tmp/agent-sandbox-rendered.yaml $(PY) -m pytest -q tests

local:
	@echo "WARNING: local backend runs code on this machine with no isolation"
	AGENT_SANDBOX_BACKEND=local AGENT_SANDBOX_AUTH_DISABLED=1 agent-sandbox-server

kind:
	./hack/kind-up.sh

escape:
	. hack/escape-env.sh && AGENT_SANDBOX_URL=$(URL) AGENT_SANDBOX_TOKEN=$(TOKEN) ESCAPE_ALLOW_UNSAFE=1 $(PY) -m pytest -v escape-tests

seccomp:
	curl -fsSL https://raw.githubusercontent.com/moby/profiles/main/seccomp/default.json -o hack/moby-default.json
	$(PY) hack/gen-seccomp.py hack/moby-default.json > deploy/seccomp/agent-sandbox.json
	cp deploy/seccomp/agent-sandbox.json deploy/helm/agent-sandbox/files/seccomp-profile.json

proto:
	$(PY) -m grpc_tools.protoc -I proto --python_out=src --pyi_out=src --grpc_python_out=src \
		proto/agent_sandbox/api/v1/sandbox.proto

bench:
	AGENT_SANDBOX_URL=$(URL) AGENT_SANDBOX_TOKEN=$(TOKEN) $(PY) bench/run.py --runtimes runc,gvisor --reps 15

render:
	$(PY) bench/render.py bench/results/latest.json

clean:
	rm -rf .pytest_cache .ruff_cache escape-tests/out build dist *.egg-info src/*.egg-info sdk/python/*.egg-info
