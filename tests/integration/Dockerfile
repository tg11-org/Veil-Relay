# Test image for the network tests (tests/integration/run.py).
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

# mitmproxy needs Python 3.12 or later.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      wireguard-tools nftables iptables iproute2 iputils-ping procps tcpdump python3 \
      python3-venv openssl curl util-linux \
 && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/veilrelay-inspect \
 && /opt/veilrelay-inspect/bin/pip install --no-cache-dir mitmproxy==12.3.2 \
 && useradd --system --no-create-home --shell /usr/sbin/nologin veilrelay-inspect
COPY inspect/inspect.py /usr/lib/veilrelay/
COPY packaging/systemd/veilrelay-inspect.service /usr/lib/systemd/system/
COPY tests/integration/systemctl /usr/local/bin/
COPY --from=build /src/target/release/veilrelay /usr/bin/
ENV VEIL_TEST_CONTAINER=1
COPY tests/integration /integration
ENTRYPOINT ["python3", "/integration/run.py"]
