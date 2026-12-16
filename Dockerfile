# syntax=docker/dockerfile:1
# Three images from one file (amd64 + arm64, so Linux servers and Apple Silicon Macs both work):
#   core  ~110 MB  local / host / ssh targets
#   k8s   + kubectl
#   full  + kubectl + boto3 (AWS SSM)

FROM python:3.12-alpine AS core
RUN apk add --no-cache openssh-client util-linux-misc ca-certificates
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ ./
RUN adduser -D -u 10001 agent && mkdir -p /app/state /app/keys && chown agent /app/state
ENV AGENT_CONFIG=/app/config.yaml AGENT_STATE=/app/state PYTHONUNBUFFERED=1
USER 10001
CMD ["python", "agent.py"]

FROM core AS k8s
USER root
ARG TARGETARCH
ARG KUBECTL_VERSION=""
RUN python - <<'EOF'
import os, platform, urllib.request
arch = os.environ.get("TARGETARCH") or {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
ver = os.environ.get("KUBECTL_VERSION") or urllib.request.urlopen("https://dl.k8s.io/release/stable.txt").read().decode().strip()
urllib.request.urlretrieve(f"https://dl.k8s.io/release/{ver}/bin/linux/{arch}/kubectl", "/usr/local/bin/kubectl")
os.chmod("/usr/local/bin/kubectl", 0o755)
print("kubectl", ver, arch)
EOF
USER 10001

FROM k8s AS full
USER root
RUN pip install --no-cache-dir boto3
USER 10001
