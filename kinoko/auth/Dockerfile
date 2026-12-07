FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       python3 iproute2 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY kinoko/auth/alakir /usr/local/bin/alakir
COPY kinoko/auth/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY kinoko/postgres/s3_server.py /usr/local/bin/s3_server.py
COPY kinoko/auth/echo_app.py /usr/local/bin/echo_app.py
COPY kinoko/auth/driver.py /usr/local/bin/driver.py
RUN chmod +x /usr/local/bin/alakir /usr/local/bin/entrypoint.sh /usr/local/bin/s3_server.py /usr/local/bin/echo_app.py /usr/local/bin/driver.py \
    && mkdir -p /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-echo/bin \
    && cp /usr/local/bin/echo_app.py /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-echo/bin/echo-app \
    && chmod +x /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-echo/bin/echo-app
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
