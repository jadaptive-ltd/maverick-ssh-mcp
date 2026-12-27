FROM eclipse-temurin:25-jre
RUN mkdir -p /data /app && chown 10001:10001 /data && chmod 700 /data
COPY classes/ /app/classes/
COPY lib/ /app/lib/
COPY --chmod=755 maverick /usr/local/bin/maverick
ENV HOME=/data MAVERICK_MCP_STATE_DIR=/data MAVERICK_SECURE_RELAY_STATE=/data/secure-relay MAVERICK_AUTH_HSM_PROVIDER=disabled
USER 10001:10001
EXPOSE 7693
ENTRYPOINT ["/usr/local/bin/maverick"]
CMD ["serve"]
