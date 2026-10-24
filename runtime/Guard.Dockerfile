FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
RUN apt-get update \
    && apt-get install -y --no-install-recommends nftables=1.0.6-2+deb12u2 iproute2=6.1.0-3 \
    && rm -rf /var/lib/apt/lists/*
COPY network_guard.py /guard.py
ENTRYPOINT ["python", "-B", "-I", "/guard.py"]
CMD ["serve"]
