FROM docker.elastic.co/ci-agent-images/sec-cloudnative-integrations/cloud-defend-builder:latest

RUN apt-get update && apt-get install -y jq neovim libelf-dev && apt-get clean

RUN mkdir -p /code \
    && mkdir -p /etc/cloud-defend \
    && mkdir -p /configmaps \
    && mkdir -p /git

RUN git clone --recurse-submodules https://github.com/libbpf/bpftool.git /git/bpftool && make -C /git/bpftool/src install


COPY /test/integration/configmaps/* /configmaps

WORKDIR /code

COPY . .

ENTRYPOINT ["./test/integration/containers/development/scripts/init.sh"]
