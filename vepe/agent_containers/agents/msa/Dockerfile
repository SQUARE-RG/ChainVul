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
# RUN pip install --user -i https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple --no-cache-dir fastapi uvicorn httpx
RUN pip install --user -i https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple --no-cache-dir mini-swe-agent 

# Copy run.py and config files
COPY run_base.py /opt/run_base.py
# COPY api_proxy.py /opt/api_proxy.py
COPY msa/run.py /opt/run.py
COPY msa/msa.env /home/user/.config/mini-swe-agent/.env
