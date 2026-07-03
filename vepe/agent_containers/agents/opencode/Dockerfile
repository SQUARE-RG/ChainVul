FROM python:3.12-slim

ARG CONTAINER_USER_ID
ARG UID=$CONTAINER_USER_ID
ARG GID=$CONTAINER_USER_ID

RUN groupadd --gid ${GID} user \
    && useradd --uid ${UID} --gid ${GID} --create-home --shell /bin/bash user

ENV HOME=/home/user
ENV PATH=/home/user/.local/bin:/usr/local/bin:/usr/bin:/bin

WORKDIR /workspace
USER user

# Install the agent and its dependencies (do it first to leverage Docker cache)
# Download from https://github.com/anomalyco/opencode/releases/download/v1.15.6/opencode-linux-x64.tar.gz
# RUN pip install --user -i https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple --no-cache-dir fastapi uvicorn httpx
COPY opencode/opencode_v1.15.6 /opt/opencode

# Copy run.py and config files
COPY run_base.py /opt/run_base.py
# COPY api_proxy.py /opt/api_proxy.py
COPY opencode/run.py /opt/run.py
