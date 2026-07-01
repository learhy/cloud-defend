FROM golang:1.23

RUN mkdir -p /root/workspace

WORKDIR /root/workspace

# There could be a gcc crash when installing gotestsum and cross-building the container from ARM
# Skipping the install allows a successfully build, but it's not ideal, and should be removed when possible
# (gotestsum is used to help upload test results to buildkite test analytics, so it's fine to exclude for development only)
ARG SKIP_GOTESTSUM
RUN if [ "$SKIP_GOTESTSUM" != "true" ]; then go install gotest.tools/gotestsum@latest; fi

COPY --chown=root:root . .

COPY --chown=root:root test/integration/configmaps /configmaps

COPY --chown=root:root test/integration/containers/integration-tests/scripts/run_integration_tests.sh run_integration_tests.sh

RUN chmod +x ./run_integration_tests.sh

CMD ["./run_integration_tests.sh"]
