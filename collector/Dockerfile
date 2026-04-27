FROM alpine:3.20

RUN apk add --no-cache \
      python3 \
      py3-pip \
      tshark \
      ca-certificates \
    && mkdir -p /app /data/raw /data/normalized \
    && python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir kubernetes

WORKDIR /app

COPY tshark_collector.py /app/tshark_collector.py
COPY normalize_flows.py /app/normalize_flows.py

RUN chmod +x /app/tshark_collector.py /app/normalize_flows.py

ENV KPI_OUT=/data/raw/flows.ndjson
ENV KPI_TSHARK_IFACE=any
ENV KPI_CAPTURE_FILTER="tcp or udp"
ENV KPI_REFRESH_SECONDS=10

# Ensure the venv python/pip are used by default
ENV PATH="/opt/venv/bin:$PATH"

CMD ["/app/tshark_collector.py"]
