FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/chakra
COPY runtime/transport.py runtime/probe.py ./
COPY chakravyuh/__init__.py chakravyuh/transport_budget.py ./chakravyuh/
# Public source must remain readable when the checkout uses a restrictive umask.
RUN find /opt/chakra -type d -exec chmod 0755 {} + \
    && find /opt/chakra -type f -exec chmod 0644 {} +
USER 1000:1000
CMD ["python", "transport.py"]
