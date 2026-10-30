FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/chakra
COPY runtime/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY chakravyuh ./chakravyuh
COPY runtime/transport.py runtime/business_server.py runtime/adv_business.py runtime/adv_agent.py ./runtime/
RUN find /opt/chakra -type d -exec chmod 0755 {} + \
    && find /opt/chakra -type f -exec chmod 0644 {} +
USER 1000:1000
CMD ["python", "-m", "runtime.adv_business"]
