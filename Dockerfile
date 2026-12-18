# syntax=docker/dockerfile:1

FROM debian:bookworm-slim
LABEL io.modelcontextprotocol.server.name="io.github.jadaptive-ltd/maverick-ssh-mcp"
LABEL org.opencontainers.image.source="https://github.com/jadaptive-ltd/maverick-ssh-mcp"
LABEL org.opencontainers.image.licenses="GPL-3.0-only"
ARG TARGETARCH

ENV MCP_HOST=0.0.0.0
ENV MCP_PORT=7693
WORKDIR /app
COPY --chmod=755 docker/native/maverick-ssh-mcp-linux-${TARGETARCH} /app/maverick-ssh-mcp
COPY --chmod=755 src/main/launchers/maverick-auth /app/maverick-auth
ENV PATH="/app:${PATH}"
VOLUME ["/root/.maverick-ssh-mcp"]
EXPOSE 7693
ENTRYPOINT ["/bin/sh", "-c", "/app/maverick-ssh-mcp --mode http --host \"${MCP_HOST}\" --port \"${MCP_PORT}\" --endpoint /mcp"]