FROM coredns/coredns:1.15.0@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26 AS upstream
FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
COPY --from=upstream /coredns /usr/local/bin/coredns
# Upstream carries NET_BIND_SERVICE file capabilities. Drop those attributes
# via a fresh ordinary copy so cap-drop ALL can execute without privilege.
RUN cp /usr/local/bin/coredns /tmp/coredns && mv /tmp/coredns /usr/local/bin/coredns
ENTRYPOINT ["/usr/local/bin/coredns"]
