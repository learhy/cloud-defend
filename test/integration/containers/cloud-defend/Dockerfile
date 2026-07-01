FROM alpine:latest

ARG ARCH

WORKDIR /root

COPY artifacts/$ARCH/cloud-defend.mock ./cloud-defend

COPY example-config.yaml ./cloud-defend.yaml

RUN chmod +x ./cloud-defend

ENTRYPOINT ["./cloud-defend", "--log-level", "0", "--config", "./cloud-defend.yaml"]
