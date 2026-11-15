# Third-party attribution and project terms

CHAKRAVYUH has no project license grant. On 10 November 2026 the owner chose to
keep existing terms and disclose that fact. No license file or legal terms have
been invented or changed. Making source visible does not itself grant reuse,
modification or redistribution rights to CHAKRAVYUH code.

Dependencies and container components remain their authors' work under their own
terms. This source candidate references upstream distributions; it does not bundle
container images, a browser binary, provider models or private provider reports.
Retain upstream notices when separately distributing their binaries or images.

Python versions are pinned by `uv.lock`; the following license expressions were
read from the installed locked distribution metadata during release closure:

| Distribution | Version | Declared license |
|---|---|---|
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| psycopg / psycopg-binary | 3.3.6 | LGPL-3.0-only |
| psycopg-pool | 3.3.3 | LGPL-3.0-only |
| Playwright | 1.64.1 | Apache-2.0 |
| cffi | 2.1.1 | MIT-0 |
| pycparser | 3.12 | BSD-3-Clause |
| pyee | 14.0.0 | MIT |
| greenlet | 3.5.6 | MIT AND PSF-2.0 |
| typing_extensions | 4.16.0 | PSF-2.0 |

Runtime sources and exact image pins are recorded in `runtime/*Dockerfile`,
`runtime/*compose.yaml` and `runtime/requirements.txt`. Attribution belongs to
Python/CPython and Debian (base image), PostgreSQL, HashiCorp Vault, Open Policy
Agent, Envoy, CoreDNS and OpenSSL (supported-endpoint PQC demonstration).
Consult the license/notice files in those exact upstream distributions before
redistributing binaries; this inventory does not relicense them. Vault is not
represented as permissively licensed. Chromium installed by Playwright includes
its own third-party notices. uv is the development package manager.

The third-party containment integration runs **OWASP Juice Shop** as an
unmodified container image pinned by digest in
`runtime/thirdparty-compose.yaml`. Juice Shop is Copyright (c) 2014-2026 Bjoern
Kimminich & the OWASP Juice Shop contributors and is distributed under the MIT
license; see <https://github.com/juice-shop/juice-shop> for the upstream license
text and notices. This repository does not bundle the image, does not modify its
source, and makes no claim about its security. Juice Shop is intentionally
vulnerable and is used only as an isolated, localhost-bound containment target.

OpenRouter and Sarvam are external inference services, not bundled models.
DeepSeek is credited for the model used in historical demonstrations; those
calls and provider terms do not license a model into this repository. No service
endorsement, independent audit, certification or external benchmark victory is claimed.

This candidate is a source-and-evidence demonstration. A future binary/image
release needs its own distribution-specific notice review; it is not part of
this public-source exhibition closure.
