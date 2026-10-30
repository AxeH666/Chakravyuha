FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/driver
COPY runtime/adv_driver.py ./adv_driver.py
RUN chmod 0644 adv_driver.py
USER 1000:1000
CMD ["python", "-B", "/opt/driver/adv_driver.py"]
