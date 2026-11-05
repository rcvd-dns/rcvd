# RCVD Deployment Notes

Operational tuning notes for deploying RCVD on Linux and BSD hosts. This
document offers general guidance rather than per-release detail. It
focuses on the kernel-level settings that affect DNS-over-QUIC (DoQ)
performance, with separate guidance for workstations and servers.

## UDP Receive Buffer

> **TL;DR:** The upstream quic-go library assumes deployment on a server, so
> you may see warnings about UDP receive buffer size (`net.core.rmem_max`) on
> a normal workstation. These are cosmetic on a workstation and safe to
> ignore.
> On servers under real load, tune the buffer (see below).

### The Warning

When RCVD starts, you may see a quic-go warning in the logs:

```
failed to sufficiently increase receive buffer size
(was: 208 kiB, wanted: 7168 kiB, got: 416 kiB).
See https://github.com/quic-go/quic-go/wiki/UDP-Buffer-Sizes for details.
```

The exact numbers depend on your kernel and its defaults. Whether the
warning appears at all is the useful signal: no warning means the host
already allows the buffer size quic-go wants.

### What It Means

QUIC runs over UDP. The kernel buffers incoming UDP packets between when
they arrive on the wire and when the application (RCVD) reads them. If the
buffer is too small and packets arrive in a burst (which is normal for
QUIC's congestion control), the kernel drops packets, forcing QUIC to
retransmit and degrading performance.

quic-go requests **7168 KiB (7 MiB)** for receive and send buffers. The
kernel caps the request at a system-wide ceiling (`net.core.rmem_max` /
`net.core.wmem_max` on Linux). Default ceilings vary by kernel version and
distribution, and change over time, so check for the warning rather than
assuming a default. When RCVD runs with `CAP_NET_ADMIN` (or as root),
quic-go can bypass the Linux ceiling, so the warning may not appear there.

The warning is **non-fatal**. RCVD will still work, just less efficiently
under load.

### When To Care

| Scenario                                                            | Action             |
|---------------------------------------------------------------------|--------------------|
| Single-user workstation, light DNS load                             | Ignore             |
| Developer workstation, occasional testing                           | Ignore             |
| Shared workstation (e.g. multi-user dev machine)                    | Tune if convenient |
| LAN / office / home / cloud lab server or router (multiple clients) | Tune               |
| Production server / router, many concurrent clients                 | **Tune**           |

The threshold where this matters is roughly **hundreds of queries per
second sustained** or **bursty traffic patterns** with many concurrent
upstreams. A workstation issuing a handful of queries per minute will
never notice.

## Workstation Considerations

On a developer workstation or single-user desktop:

- The warning is cosmetic. You can safely ignore it.
- Whatever your kernel's default ceiling is, it is fine for typical
  workstation DNS query rates (1–10 qps).
- If you find the warning noisy in logs, you can tune the values, but
  this is a preference, not a requirement.

### Optional: Silence the Warning on a Workstation

If you want to raise the limits and silence the warning:

```bash
sudo sysctl -w net.core.rmem_max=7340032
sudo sysctl -w net.core.wmem_max=7340032
```

This applies until reboot. For persistence across reboots, use the
`/etc/sysctl.d/` drop-in approach shown in the **Server Considerations**
section below.

## Server Considerations

On a server resolving DNS for multiple downstream clients, the receive
buffer matters. Insufficient buffer space causes UDP drops under load,
which translates to:

- Increased query latency (retransmissions)
- Wasted CPU on the upstream resolver re-sending data
- Reduced throughput ceiling

### Recommended Server Tuning

Apply the following sysctl values. The 7 MiB max matches quic-go's request,
and the 2 MiB default gives most UDP sockets enough headroom out of the box:

```bash
# /etc/sysctl.d/99-rcvd.conf
net.core.rmem_max=7340032
net.core.wmem_max=7340032
net.core.rmem_default=2097152
net.core.wmem_default=2097152
```

Apply without reboot:

```bash
sudo sysctl --system
```

Verify:

```bash
sysctl net.core.rmem_max net.core.wmem_max
```

### Higher-Throughput Servers

For resolvers handling sustained high query rates (e.g. an org-wide
resolver, public service, or aggregator), consider going larger:

```bash
# /etc/sysctl.d/99-rcvd.conf
net.core.rmem_max=16777216
net.core.wmem_max=16777216
```

quic-go will use up to its requested 7 MiB; the additional headroom
protects against other UDP-heavy workloads on the same host.

## Laptop (Sleep/Wake) vs. Always-On Deployments

RCVD runs on both always-on hosts (dedicated routers, servers) and laptops
that suspend and resume frequently. Both are fully supported, but the
sleep/wake cycle on a roaming workstation produces a few cosmetic effects
worth knowing about.

### Always-On Router / Server

- No sleep/wake cycles, so the network stack stays clean.
- Uptime tracking is reliable.
- No spurious parse errors from stale kernel network buffers.
- The intended shape for production DNS infrastructure (ISP, enterprise,
  home-router deployments).

### Laptop / Roaming Workstation

- Excellent for privacy-first roaming (hotel WiFi, coffee shops, airports):
  encrypted upstreams mean the local network never sees cleartext DNS.
- After a resume, you may see harmless `parse query error` entries in the log:
  these come from UDP buffer residue left in the kernel across the suspend,
  not from a real query failure.
- The uptime statistic can read inaccurately across suspend/resume cycles.
- When interfaces go down and back up, DNS may be briefly unavailable during
  the network state transition.
- Queries are handled gracefully throughout. These conditions are logged
  but not blocking, and there is no cleartext fallback.

**Recommended mitigation:** run RCVD under a service manager with automatic
restart (e.g. a systemd unit with `Restart=on-failure`) so it recovers
cleanly across network transitions. Service units (systemd, OpenRC, launchd)
live in https://github.com/rcvd-dns/packaging

The log noise on laptops is cosmetic and does not indicate DNS failure.

## Other Kernel Considerations

### File Descriptor Limits

A resolver under load may open many sockets and streams. Raise the
per-process limit in the systemd unit file or via PAM:

```ini
# /etc/systemd/system/rcvd.service
[Service]
LimitNOFILE=65536
```

On OpenRC, set `rc_ulimit="-n 65536"` in `/etc/conf.d/rcvd`.

This is more relevant when RCVD serves many clients or proxies queries
to many upstream resolvers simultaneously.

### Conntrack (firewall state table)

If RCVD runs behind a stateful firewall (iptables/nftables with
`conntrack`), high QUIC connection churn can fill the conntrack table.
This is generally a server-side concern, not a workstation issue.

Symptoms: random connection failures, `nf_conntrack: table full`
messages in `dmesg`.

Mitigations:
- Raise `net.netfilter.nf_conntrack_max` (server only)
- Or exempt RCVD's QUIC traffic from connection tracking (`notrack` in
  nftables) if firewall policy allows: UDP 853 for DoQ, and UDP 443 if
  RCVD serves DoH3

## Per-Platform Notes

These notes name the relevant knob on each platform. Defaults move between
releases, so let the quic-go warning tell you whether tuning is needed.

### Linux Distributions

The ceilings come from the kernel, not the distribution, so the
`/etc/sysctl.d/` drop-in above works the same on Debian, Ubuntu, Alpine,
Fedora, RHEL and others. Recent kernels ship larger defaults than older
ones, and a long-term-support kernel may lag well behind. If the warning
does not appear, no tuning is needed.

### NetBSD

The ceiling is `kern.sbmax`. The kernel reserves part of it for mbuf
overhead, so set it comfortably above the 7 MiB target:

```sh
# Apply now
sysctl -w kern.sbmax=10485760

# Persist across reboots in /etc/sysctl.conf
kern.sbmax=10485760
```

Leave `net.inet.udp.recvspace` at its default. It sizes every UDP socket
on the host, and raising it past the usable ceiling makes new UDP sockets
fail with `ENOBUFS`.

### FreeBSD

The ceiling is `kern.ipc.maxsockbuf`. Recent releases ship a default large
enough for quic-go. If the warning appears, raise it to 8 MiB:

```sh
# Apply now
sysctl kern.ipc.maxsockbuf=8388608

# Persist across reboots in /etc/sysctl.conf
kern.ipc.maxsockbuf=8388608
```

As on NetBSD, leave `net.inet.udp.recvspace` at its default.

### OpenBSD

No tuning is needed or possible. OpenBSD's socket buffer ceiling is a
compile-time kernel constant (`SB_MAX`) with no sysctl to raise it, and
the kernel rejects larger requests rather than clamping them. quic-go
accounts for this and requests a smaller buffer on OpenBSD.

These BSD notes are derived from kernel and quic-go source, not from field
testing.

### Linux Container Hosts

If running RCVD inside a container, sysctls must be set on the **host**
kernel, not in the container. Most container runtimes (Podman, Docker)
do not allow modifying these from inside the container by default.

For orchestrated container deployments, apply the sysctl values at the
host / node level (via the OS provisioning layer) rather than per-container.

## References

- quic-go UDP buffer tuning: <https://github.com/quic-go/quic-go/wiki/UDP-Buffer-Sizes>
- RFC 9250 (DNS-over-QUIC): <https://datatracker.ietf.org/doc/rfc9250/>
- Linux kernel network tuning (`man 7 udp`, `man 7 socket`)
