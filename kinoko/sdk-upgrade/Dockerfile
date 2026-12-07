FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY kinoko/sdk-upgrade/alakir /usr/local/bin/alakir
COPY kinoko/sdk-upgrade/alakir_sdk_v1.wasm /usr/local/share/alakir_sdk_v1.wasm
COPY kinoko/sdk-upgrade/alakir_sdk_v2.wasm /usr/local/share/alakir_sdk_v2.wasm
COPY kinoko/sdk-upgrade/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY kinoko/sdk-upgrade/driver.py /usr/local/bin/driver.py
COPY kinoko/postgres/s3_server.py /usr/local/bin/s3_server.py
RUN chmod +x /usr/local/bin/alakir /usr/local/bin/entrypoint.sh /usr/local/bin/driver.py /usr/local/bin/s3_server.py
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
