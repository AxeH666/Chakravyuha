# External qualification infrastructure checklist

The development team has a dedicated resettable Ubuntu guest with its own
Docker daemon. The team uses isolated test custody. A separately administered
evidence and backup destination and an unfamiliar operator for the comparison
remain unavailable. Local installation and the synthetic handoff qualify only
the tested workflows. See the [distribution guide](customer-distribution.md).

Reserve the following facilities for the reproducible installable baseline and
subsequent qualification. Reuse eligible equipment. The planning capacity is
for staging and can be adjusted from cold-run measurements.

| Facility | Mandatory prerequisites | Recommended capacity |
|---|---|---|
| Standard Linux deploy/qualification host (PR25, FW-01/05/13/20) | One dedicated, resettable standard Linux host or VM. Local Unix-socket Linux Docker daemon with host-matching kernel, cgroup v2 and seccomp. Clean full clone for scorecard history, pinned Python 3.12-compatible environment, Docker/tooling and image digests. Operator has scoped access for install, removal, native probes and an approved restart of this dedicated daemon. Support the exact enrolled workloads. Capacity must run the protected and matched baseline configurations and concurrently hold original and restored state. | Ubuntu Server 24.04 LTS amd64, 8 dedicated vCPUs, 16 GiB RAM, 150 GiB SSD for serial testing. Reserve 32 GiB if running local model and larger application workloads together. Use a clean VM or dedicated bare metal and export only redacted results. |
| Network | Private controlled network, local loopback HTTPS, approved private administration path, DNS/TLS reachability for pinned dependency and image acquisition or a verified offline mirror. Provision separate test paths for required IPv4/IPv6 and local/remote scope controls. Permit only the approved external DRONA endpoint when qualified. Keep customer production and public inbound traffic outside the trial. | Private VLAN or isolated VM networks. Allow short-lived SSH to the qualification host from a named jump host with individual credentials. |
| Independent Vault, evidence and backup (PRs03/09, FW-02–04, G11) | Vault administration and keys separate from the workload. Independently administered destination and verifier, distinct credentials and trusted public pins/checkpoints. Workload and decoy identities cannot read, rewrite or delete the retained evidence or backups. Separate recovery material, access to the retained original records and a clean restore destination. Record all three exact restores, denied access, tamper and recovery evidence under the locked G11 protocol. | Reuse an existing separately administered storage service or reserve a separate VM/storage account. Keep one source, one working restore, and three retained qualification copies plus raw evidence and headroom. Confirm retention and recovery targets before ordering. |
| Android native (CPP-01 and joined Stage 5) | One owner-approved managed-profile-eligible Android device with observed test controls and hardware-backed identity (the recorded device is OPPO F21 Pro, Android 14/API 34), one named iPhone client, one separate trusted laptop client and private LAN. Freeze source and run the two required native cycles with fresh enrollment/file for the independent repeat. | Reuse qualified hardware where possible, with an isolated AP or Wi-Fi segment. A spare Android test device avoids changes to a personal phone. |
| DRONA provider and Stage 5 operator trial (G18/G19, Q-04/Q-12) | Approved endpoint/model, scoped credential, redacted-data handling, explicit budget, and frozen live cohort. Independent authorized operator who has never used the installation, trust/key handoff, fresh native cases, and the matched workflow prescribed by Q-12. | Book uninterrupted trial time, use a dedicated provider credential and retain redacted independent observations. A GPU is unnecessary for the external endpoint path. |
| Review and freeze | Exact source, dependency and image pins, signed artifact digest, the real scope and evidence of cleanup. Independent access to review or reproduce the exact candidate. Preserve original failures, denominators and unresolved custody or platform claims. | Clean build and separate verification environments, both before customer access. |

A qualified fixed CPU/RAM/disk minimum is not yet established. Disk must cover
unpacked pinned images, installed bits, workload volumes, simultaneous source
and restore, and retained evidence. Known component measurements are
1,359,293,444 bytes for the pinned local model and 60,290,560 bytes for the Twenty
onboarding helper archive. Record peak disk and memory during cold install,
the matched load and the restore trial before publishing a supported minimum.
The recommended capacity is an engineering reservation, not a throughput or
latency guarantee.

- [Standard Linux preflight](linux-validation.md) and [Docker Engine support on Ubuntu](https://docs.docker.com/engine/install/ubuntu/)
- [Backup and recovery](backup-recovery.md) and [independent custody obligations](../Future%20Work.md)
- [Android native cycles](adapters/ANDROID_WIRELESS_STAGE_1_PLAN.md) and [Android work-profile prerequisites](https://developer.android.com/work/dpc/build-dpc)
- [Operator and provider qualification requirements](../CHAKRAVYUH_ORGANIZATIONAL_SECURITY_INTELLIGENCE_REQUIREMENTS_v0.1.md#6-demonstrations-and-measurable-acceptance)
- [Twenty onboarding measurements](evidence/twenty-fresh-onboarding.json) and [local model evidence](adapters/AGENT_FRAMEWORK_QUALIFICATION.md)

The local executable console rehearsal used a 1,039,157-byte archive and a
39 MiB installed tree including its dependencies and two small archived
cases. It used an existing uv cache; that footprint does not include the
cache, runtime containers, a local model or the independent restore volumes.
