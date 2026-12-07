FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       python3 iproute2 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY kinoko/sandbox/alakir /usr/local/bin/alakir
COPY kinoko/sandbox/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY kinoko/postgres/s3_server.py /usr/local/bin/s3_server.py
COPY kinoko/sandbox/sock_proxy.py /usr/local/bin/sock_proxy.py
COPY kinoko/sandbox/driver.py /usr/local/bin/driver.py
RUN chmod +x /usr/local/bin/alakir /usr/local/bin/entrypoint.sh /usr/local/bin/s3_server.py /usr/local/bin/sock_proxy.py /usr/local/bin/driver.py \
    && mkdir -p /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-runner/bin /nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-unpriv/bin \
    && cp /usr/local/bin/sock_proxy.py /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-runner/bin/sock-proxy \
    && cp /usr/local/bin/sock_proxy.py /nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-unpriv/bin/sock-proxy \
    && chmod +x /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-runner/bin/sock-proxy /nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-unpriv/bin/sock-proxy
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
