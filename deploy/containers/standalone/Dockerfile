ARG AGENT_CONTAINER_TAG

FROM docker.elastic.co/beats/elastic-agent:${AGENT_CONTAINER_TAG}

COPY --chown=elastic-agent:elastic-agent ./artifacts/amd64/cloud-defend /tmp/cloud-defend
COPY --chown=elastic-agent:elastic-agent ./deploy/containers/elastic-agent/cloud-defend.spec.yml /tmp/cloud-defend.spec.yml

USER root

RUN /bin/bash -c "set -e; export VAR=\$(ls /usr/share/elastic-agent/data | grep elastic-agent-); cp /tmp/cloud-defend* /usr/share/elastic-agent/data/\${VAR}/components/; chmod 755 /usr/share/elastic-agent/data/\${VAR}/components/cloud-defend; rm -rf /tmp/cloud-defend*"

ENTRYPOINT ["/usr/share/elastic-agent/elastic-agent", "container", "-c", "/etc/elastic-agent/agent.yml"]
