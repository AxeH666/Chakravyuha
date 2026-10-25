# Runtime source image self-review

Author self-review, 26 October 2026 (Asia/Kolkata). Tested runtime/probe revision
`b9145d37e3f62d22e6a599b74b7540acc6263504`; later delta is documentation/evidence.

Base transport's imported deadline module was missing from its image. The build
now uses the root allowlisted context and explicitly includes just that module
and package initializer. Public source normalization matches Evidence.Dockerfile
and is confined to `/opt/chakra`; private runtime mounts are untouched. Final
context exclusions remove nested caches and loose bytecode. No policy, TLS,
credential, deadline, image pin or dependency lock is weakened.

Validation: six serial `--no-cache` builds from committed public bytes with
ordinary versus restrictive permissions; 43 real checks pass. Non-root imports,
readability, exact source hashes, ownership/modes and denied writes were observed
inside actual network-disabled/read-only containers. The probe itself creates
unique owner/instance labels and checks exact IDs/labels before removing fixtures;
all six containers/images were removed, no broad daemon prune. Existing transport
verify passes all 26 checks and cleans its owned containers/networks. Full unit
suite passes 321 tests (existing TemporaryDirectory warnings only). Failed before
runs remain separately recorded. No native benchmark/performance claim is made
while the owner's existing demo continues to run.

All context input bytes originate in tracked public source. Ignored marker files
are synthetic; no real credential is copied into the fixture context. Public
artifacts contain source/image hashes and synthetic tracebacks, not PKI/secrets.
Source hashes in the runtime report now include the new package dependency and
root ignore rules. The standalone cold-build report separately fingerprints its
probe and all context source inputs.

Limits: exact copied-source equivalence is not whole-image byte reproducibility;
package/base/image metadata are not compared. Retain BuildKit caches on the shared
daemon. Same-host Docker Desktop validation is not standard-Linux qualification.
G14/G16 failures, remaining mandatory gates and independent-custody gaps persist.
Final pushed-head independent DeepSeek review remains required before merge.
