# Cold image source qualification

The base transport image omitted `chakravyuh.transport_budget`, so a fresh
build could not import its server. Base/PQC images also preserved restrictive
checkout modes, preventing UID 1000 from reading public source. Root build-context
rules re-included nested Python caches. These defects undermine reproducibility;
a passing test against an old cached image does not resolve them.

The base Compose build now uses the repository root and copies the small imported
package explicitly. Base and PQC images normalize only `/opt/chakra` public files
to root-owned 0644 and directories to 0755, matching the existing evidence image.
Private runtime bind mounts/tmpfs are created separately and are not chmodded.
The root context explicitly excludes Python bytecode/cache directories after its
source subtree inclusions. These are not a strict recursive file allowlist.
Pinned upstream images and dependencies are unchanged.

Run from a clean committed source tree, serially with other native builds:

```sh
.venv/bin/python tools/verify_image_sources.py
.venv/bin/python -m chakravyuh.runtime verify
```

The first command constructs two private contexts from committed public bytes:
ordinary 0644/0755 and restrictive 0600/0700 files/directories. Synthetic ignored
files are added to test exclusion, including nested bytecode and a fake `.local`
file. It cold-builds all three images with unique fixture tags/labels. Six
network-disabled, read-only, capability-dropped UID-1000 containers import their
real modules, read/hash every public file and attempt denied writes. Exact
committed file sets and normalized source trees must match across contexts.
Private logs retain build failures, native exits, image IDs and cleanup results.
Containers and images are removed only after exact ownership-label verification.

This proves the copied application source and permissions, not byte-identical
whole images: base layers, package installation and image metadata are outside
that comparison. BuildKit cache retention is not broadly pruned on the shared
daemon. No production data or dedicated provider credential enters a context.
The full component transport probe separately exercises actual TLS and runtime
enforcement. Standard-Linux portability and complete product acceptance remain
unproven; the available engine is Docker Desktop under WSL2.

Before-fix native failures remain retained separately; correction results are
recorded only after the committed-source probes finish.

At committed `b9145d37e3f62d22e6a599b74b7540acc6263504`, all **43 source-image
checks**, **26 native transport checks**, and **321 unit tests** passed. The six
source fixtures were removed with no remaining labelled containers/images; the
transport fixture removed its owned containers/networks and retained private PKI.
Base/evidence/PQC public-file counts were 4/96/2 in both checkout modes. Exact
source manifests, image IDs, before-fix failures and raw private report hashes
are in `docs/evidence/image-source-qualification.json`. Documentation/evidence
updates after that commit do not change the tested runtime or probe sources.
Final-head DeepSeek review passed at `f138444`; PR #29 merged as `e467a2d`.
[Review scope and bounded findings](reviews/pr29-independent-review.md) distinguish
source modes from read-only-mount write denial, named COPY from cache exclusion,
and network-disabled runtime checks from network-using cold builds.
