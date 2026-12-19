# Test only. Build each target separately with an empty context.
FROM python:3.13.16-slim-bookworm@sha256:73aa5faee130c60da030e105ec971ccf57473fbd22ce73bd6fc9ba99a40b838d AS base

FROM base AS controller
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client \
    && pip install --no-cache-dir ansible-core==2.21.5 \
    && useradd --uid 10001 --create-home deployer
ENV HOME=/tmp/deployer ANSIBLE_HOME=/tmp/.ansible ANSIBLE_LOCAL_TEMP=/tmp/ansible ANSIBLE_REMOTE_TEMP=/tmp/ansible-remote
USER 10001:10001
WORKDIR /tmp

FROM base AS guest
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server \
    && mkdir -p /run/sshd && rm -f /etc/ssh/ssh_host_* && touch /etc/machine-id
