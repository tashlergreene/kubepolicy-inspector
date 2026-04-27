FROM python:3.12-slim

WORKDIR /app

# Copy your filter script into the image
COPY scripts/filter_noise_flows.py /app/filter_noise_flows.py

# Copy entrypoint
COPY containers/flow-filter/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

# Optional: run as non-root
RUN useradd -u 10001 -m appuser
USER 10001

ENTRYPOINT ["/app/entrypoint.sh"]
