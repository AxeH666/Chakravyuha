FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/chakra
COPY runtime/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY chakravyuh ./chakravyuh
COPY runtime/transport.py runtime/evidence_server.py runtime/session_server.py runtime/authorization_server.py runtime/authorization_fixture.py runtime/business_server.py runtime/data_executor.py runtime/world_server.py ./runtime/
# COPY preserves restrictive checkout modes. Only non-secret framework source
# is present here; normalize it before switching to the unprivileged runtime.
RUN find /opt/chakra -type d -exec chmod 0755 {} + \
    && find /opt/chakra -type f -exec chmod 0644 {} +
USER 1000:1000
CMD ["python", "-m", "runtime.evidence_server"]
