# rcvd 1 "2026-12-02" "rcvd 0.3.2" "User Commands"

## NAME

rcvd \- Resilient, Cryptographic, Verifiable DNS

## SYNOPSIS

**rcvd** [**-config** *path*] [*flag*]

## DESCRIPTION

**rcvd** is a single statically-linked binary that performs privacy-first encrypted DNS forwarding and serving. Its defining invariant:
every query that leaves the host does so over an encrypted transport. If every configured encrypted upstream fails, **rcvd** returns
SERVFAIL rather than falling back to cleartext DNS. Port 53 is never a plaintext egress: **rcvd** may accept plaintext queries on a
**loopback** port 53 (Mode 1), but every query leaving the host is encrypted, and binding port 53 on a non-loopback interface is
rejected at startup.

**rcvd** operates in two modes, selectable per configuration file:

**Mode 1 (Forwarder):** Accepts plain DNS from local or LAN clients (loopback or configured listen address) and forwards each query
upstream over an encrypted transport (DoQ, DoT, or DoH). The client-to-rcvd link is plaintext; the off-host leg is always encrypted.

**Mode 2 (Upstream Service):** Exposes encrypted DoH, DoT, and/or DoQ endpoints that other resolvers or browsers query directly. Both
ends of the query path are then encrypted. TLS certificates are provided via auto-generated self-signed certificate (testing),
operator-supplied cert/key, or certmagic ACME automation.

Because both the forwarding and serving legs are encrypted, two or more **rcvd** instances in different locations can be chained - a
Mode 1 forwarder pointing at another instance's Mode 2 endpoint - with the off-host link encrypted end to end.

Both modes may run simultaneously from a single process, sharing one in-memory cache.

All flags are boolean (they take no value argument). The config file path is the one exception and uses **-config** *path*. Passing a
path as a bare positional argument is an error; see **COMMON MISTAKES** below.

## OPTIONS

**-config** *path*

Path to the TOML configuration file. Defaults to **rcvd.toml** in the current directory. For system deployments use the full path, e.g.
**/etc/rcvd/rcvd.toml**.

**-stats**

Connect to the running instance's Unix socket and print aggregate statistics, then exit. Requires **stats_enabled = true** in the
configuration file. The socket path is derived from the config file name.

**-audit**

Connect to the running instance's Unix socket and print the live posture report: active listeners, no-cleartext invariant confirmation,
and cache type. Requires **stats_enabled = true**. The posture reflects the running process's loaded configuration, not just the file
on disk, confirming what is actually in force.

**-blocklist-reload**

Connect to the running instance's Unix socket and trigger a hot-reload of the blocklist **files** the running process already knows
about (the set of **[blocklists] files** it read when it started), then exit. Requires **stats_enabled = true**: the Unix control
socket this connects to is created by the statistics feature, so with statistics off there is no socket to reach and the command cannot
signal the daemon (the blocklist itself still filters normally; only this live-reload verb is unavailable). The reload re-reads those
same files from disk, rebuilds the entire in-memory set, and atomically swaps it in, so both **added and removed** domains *within the
known files* take effect without restarting the process, preserving statistics, cache, and connections. It is asynchronous and
non-blocking: the command returns immediately with an acknowledgment while the (potentially minute-long) rescan runs in the background,
exactly like the startup load, so DNS is never paused. Final counts are written to the daemon log when the swap completes. Edit the
file(s), then run this. Only local **files** are reloaded; **update_urls** are not re-fetched.

Note: this reloads the *contents* of the already-known files only. It does **not** re-read the config, so **adding a new path to
[blocklists] files (or removing one) is not picked up by a hot-reload**; the running process keeps the file set it started with.
Changing the set of blocklist files requires restarting the process so it re-reads the config.

**-allowlist-reload**

Connect to the running instance's Unix socket, re-read the **[allowlist] files** the process loaded at startup, and atomically swap in
the new set, then exit. Requires **stats_enabled = true**. Unlike **-blocklist-reload** this is **synchronous**: the command waits for
the result and prints one line. On success it prints **allowlist reloaded: N entries from M file(s)** and exits **0**. On any error
(missing file, invalid line, zero entries across all files) it prints **allowlist reload FAILED, previous list still active:** followed
by **file:line: reason**, and exits **1**; the running list is left unchanged, so a bad edit never widens or empties it. With no
allowlist enabled it prints **allowlist reload unavailable: allowlist not enabled** and exits **1**. Names removed from the list are
refused immediately, even if an answer for them is cached.

Like **-blocklist-reload**, this does **not** re-read the config: adding or removing a path in **[allowlist] files** requires a
restart. To retire a temporary allowlist file without a restart, empty it (comments only) and reload; deleting the file makes the
reload fail and keeps the previous list active.

**-verify-upstream**

Load the configuration, probe every configured upstream with a real, **CA-validating** TLS handshake, and print the certificate chain
for each: subject, issuer, SANs, validity window, key type, and SHA-256 fingerprint. Does not require a running instance. Exits
non-zero if any upstream probe fails, except as noted for pinned upstreams below.

This verb asks only "does the upstream present a CA-valid (Web-PKI or private-CA) certificate for its name?" It is intentionally
**not** pin-aware. An upstream that is verified in production by an SPKI **pin** (a self-signed leg with **pinned_pubkey** set) is
rejected by the CA check with *certificate signed by unknown authority*. That is expected and does not mean the live path is broken,
so such an upstream is reported as **SKIPPED** (with the CA error shown for reference) and does not affect the exit status. A pinned
upstream that cannot be reached at all is still reported as **FAILED**. Use **-verify-pin** to validate a pinned upstream.

**-verify-pin**

Load the configuration and, for every upstream that has **pinned_pubkey** set, dial it the way the live pinned resolver path does (no
CA-chain check; exact SubjectPublicKeyInfo match) and report **OK** or **MISMATCH** against the configured pin. Upstreams with no pin
are skipped. Does not require a running instance. Exits zero only if every pinned upstream matches, so cron or monitoring can catch a
silent key rotation on the far end. This is the audit verb of the pin lifecycle; see **-show-pin** for bootstrap.

**-show-pin** *index*

Probe the upstream at the given **0-based index** into the **[[upstreams]]** list, and print only its leaf SPKI pin
(**sha256//BASE64**) to standard output, nothing else, ready to paste into that upstream's **pinned_pubkey**. All diagnostics go to
standard error, so `pin=$(rcvd -show-pin 0 -config /etc/rcvd/rcvd.toml)` captures exactly the pin. No pin need be configured (that is
the point: you are generating one). Works against a self-signed leg. This is the bootstrap verb of the pin lifecycle: **-show-pin**
(generate) → **pinned_pubkey** (configure) → **-verify-pin** (audit).

**-verify-self**

Probe this instance's own Mode-2 listeners (DoH/DoT/DoQ) with a real TLS handshake and print the certificate presented to clients:
subject, issuer, SANs, validity window, key type, fingerprint, and the leaf **SPKI pin** (**sha256//BASE64**). The pin is the same
value a client configures as **pinned_pubkey** and validates with **-verify-pin**, so an operator managing both ends can copy it
directly from this output. Classifies the cert source as SELF-SIGNED (tls_cert_autogen) or CA-ISSUED (certmagic/ACME or
bring-your-own). When **tls_automation** is configured, the report header shows the DoH hostname (the first **allowed_domains** entry),
which is also used as the default DoH SNI (see **-server-name**). Requires the instance to be running with Mode 2 enabled. If Mode 2 is
disabled, reports that there is nothing to verify.

**-server-name** *name*

TLS SNI hostname to use when probing with **-verify-self**. For the DoH listener, defaults to the configured DoH hostname
(**tls_automation** **allowed_domains**) when set, otherwise the hostname derived from the listener's address; DoT/DoQ use the
listener-derived hostname. Pass this flag to override, e.g. to force a specific SNI when the instance serves multiple names.

**-version**

Print the version string and build timestamp, then exit.

**-help**

Print a short usage summary, then exit.

## COMMON MISTAKES

**rcvd** action flags are boolean and do not consume a path argument. Passing a path positionally is silently parsed as a leftover
argument and causes an error. The config path always goes with **-config**:

	WRONG:  rcvd --stats /etc/rcvd/rcvd.toml
	RIGHT:  rcvd -config /etc/rcvd/rcvd.toml -stats

	WRONG:  rcvd --verify-self /etc/rcvd/rcvd.toml
	RIGHT:  rcvd -config /etc/rcvd/rcvd.toml -verify-self

**rcvd** will print a diagnostic naming the unexpected argument and show the corrected form.

## EXAMPLES

**Run a Mode-1 forwarder (local host)**

	rcvd -config /etc/rcvd/rcvd-resolver.toml

**Run a Mode-1 LAN-facing router forwarder**

	rcvd -config /etc/rcvd/rcvd-router.toml

**Run a Mode-2 upstream service (DoH/DoT/DoQ endpoint)**

	rcvd -config /etc/rcvd/rcvd-upstream.toml

**Query live statistics from a running instance**

	rcvd -config /etc/rcvd/rcvd.toml -stats

**Inspect the live posture of a running instance**

	rcvd -config /etc/rcvd/rcvd.toml -audit

**Hot-reload the blocklist after editing it (no restart, stats preserved)**

	# edit /etc/rcvd/domainswild: add or remove domains
	rcvd -config /etc/rcvd/rcvd.toml -blocklist-reload

**Reload the allowlist after editing it (synchronous; exit status reports the result)**

	# edit /etc/rcvd/allow.txt: add or remove domains
	rcvd -config /etc/rcvd/rcvd.toml -allowlist-reload || echo "reload failed; old list still active"

**Verify TLS certificates of all configured upstreams (CA validation)**

	rcvd -config /etc/rcvd/rcvd.toml -verify-upstream

**Generate the SPKI pin for the first upstream (bootstrap a pin)**

	pin=$(rcvd -config /etc/rcvd/rcvd.toml -show-pin 0)
	# paste $pin into that upstream's pinned_pubkey = "sha256//…"

**Validate configured pins against the live servers (audit)**

	rcvd -config /etc/rcvd/rcvd.toml -verify-pin

**Inspect the TLS certificate this Mode-2 instance presents to clients**

	rcvd -config /etc/rcvd/rcvd-upstream.toml -verify-self

**Inspect the cert using a specific hostname (for certmagic on-demand TLS)**

	rcvd -config /etc/rcvd/rcvd-upstream.toml -verify-self -server-name doh.example.com

## FILES

**/etc/rcvd/**

Default directory for configuration files. Multiple config files are kept here; one is activated per running instance via **-config**.

**/etc/rcvd/rcvd.toml** (or symlink)

The conventionally active configuration file on production deployments.

**/run/rcvd/\*.sock**

Unix sockets for the statistics and audit interface, one per running instance. The socket name is derived from the config file name
(e.g. **rcvd.toml** → **rcvd.sock**).

**/var/log/rcvd/rcvd.log**

Default log file (used when **[logging] file** is unset). Set **file = "stdout"** in the **[logging]** section to log to stdout instead
(recommended for containers), or **file = "stderr"**.

## CONFIGURATION

Configuration is TOML. Strict unknown-key rejection is enforced: any unrecognized key is a hard startup error rather than a
silently-ignored typo.

Key sections:

**[resolver]**: Mode 1 forwarder settings. **enabled** activates Mode 1 (a config may define this section without turning it on).
**listen** sets the address and port (default **127.0.0.1:5300**). Binding port 53 on a non-loopback address is rejected at startup.
Every listen address (including the Mode 2 **listen_doh**, **listen_dot**, and **listen_doq**) must use an IP literal or an empty host;
hostnames are rejected, since resolving them would send a cleartext DNS query.

**[[upstreams]]**: One block per upstream. **host** is the hostname used for TLS SNI and certificate validation (required). **name** is
an optional label for statistics output, and **port** is **required** and explicit; rcvd assumes no default, so state the port you
intend to reach (typically 853 for DoQ/DoT, 443 for DoH). Each block selects exactly one encrypted protocol: **doq = true**
(DNS-over-QUIC, RFC 9250), **dot = true** (DNS-over-TLS, RFC 7858), or **doh = true** (DNS-over-HTTPS, RFC 8484). For DoH, **doh_path**
sets the query path (default **/dns-query**) and **doh3 = true** uses HTTP/3 over QUIC (DoH3) instead of HTTP/2 over TCP. Multiple
blocks provide ordered fallback.

The optional **ip** field pins the dial target so the upstream needs no name resolution at startup. Without it, rcvd cannot resolve the
hostname itself (it has no cleartext bootstrap path), so you must supply the address (obtained out-of-band, e.g. with **dig** or
**q**). The optional **pinned_pubkey** field pins the upstream's leaf SubjectPublicKeyInfo as **sha256//BASE64** (see **-show-pin** to
generate one and **-verify-pin** to audit it); when set, that upstream is validated by exact key match rather than CA chain, enabling a
self-signed encrypted leg.

**[upstream_service]**: Mode 2 service settings. **enabled** activates Mode 2. **listen_doh**, **listen_dot**, and **listen_doq** set
the endpoint addresses; **doh3 = true** also serves DoH3 (HTTP/3 over QUIC) on the **listen_doh** address. TLS is configured via
**tls_cert_autogen** (self-signed), **tls_cert**/**tls_key** (bring-your-own), or **tls_automation** (certmagic). With
**tls_cert_autogen**, **tls_cert_hosts** adds extra hostnames or IPs to the self-signed certificate's SAN (e.g. a tunnel or LAN name
that clients connect by) on top of the auto-derived listen-address hosts and loopback.

**advertise_ips** lists the public IP addresses clients reach this instance at, published as the **ipv4hint**/**ipv6hint** of every DDR
(RFC 9462) SVCB record rcvd serves for **_dns.resolver.arpa**. One setting covers all listeners, since each designation names the same
host. When a listener binds a concrete IP literal, that address is used automatically and this setting is redundant. Set it whenever a
listener binds a wildcard address (**0.0.0.0** or **::**) or sits behind NAT, because rcvd cannot then determine the address clients
actually dial.

Setting it matters for mobile discovery: Android's native resolver requires the hints. It reads the SVCB record and connects to the
first hint address directly, never resolving the record's target name, so a record without hints is discarded and the system falls back
to DoT on port 853. rcvd logs a warning at startup when it advertises DDR without hints. Values must be IPv4 or IPv6 literals (a
hostname is rejected at startup), and both families should be listed on a dual-stack endpoint.

## DISCOVERY OF DESIGNATED RESOLVERS (DDR)

When the upstream service runs with a certificate hostname configured, rcvd answers the RFC 9462 discovery probe (an SVCB query for
**_dns.resolver.arpa**) about itself, on every listener. It advertises one SVCB record per encrypted transport it is actually serving,
ordered by the SVCB priority field: DoH first (priority 1), then DoT (2), then DoQ (3). DoH leads because it is the transport
discovering clients act on and its port 443 survives networks that block port 853.

The records are synthesized, never fetched. **_dns.resolver.arpa** is a special-use name that cannot be delegated in the global DNS, so
a resolver answering for itself is the only conformant implementation; there is nothing to publish in a zone file.

rcvd serves **resolver.arpa** as a locally served zone (RFC 9462 section 6.4, RFC 6303). Every other name and record type under it is
answered with NODATA and a SOA for negative caching, and none of them are forwarded upstream. A resolver with no certificate hostname
advertises nothing but still answers the zone, giving clients an explicit "no designated resolver" signal rather than a query that
leaks to a third party.

Choosing among the three TLS options:

**tls_automation** is the option for any endpoint reached directly by a browser or by a native mobile DNS client. Browsers refuse a
self-signed DoH resolver and fall back silently (the "add a security exception" flow does not apply to the DoH/TRR path), and native
mobile clients (iOS DNSecure, Android Private DNS) have no exception mechanism at all. Both require a real domain name and a CA-trusted
certificate for that name.

**tls_cert**/**tls_key** is the option for a pinned deployment. The certificate may be self-signed: a client using **pinned_pubkey**
authenticates the SPKI, not a CA chain. What matters is that the key is stable on disk, so the pin keeps matching across restarts.

**tls_cert_autogen** generates a new key pair at every start. It suits development and testing (**curl -k**, container suites) and
deployments behind a TLS-terminating proxy that presents a real certificate to clients. Because the key moves, the served SPKI changes
on every restart: **tls_cert_autogen is incompatible with SPKI pinning**, and rcvd refuses to start when it can detect the combination
(Mode 2 autogen while an upstream sets **pinned_pubkey**). Prefer **tls_cert**/**tls_key** whenever any client pins this instance.

**[tls_automation]**: certmagic/ACME settings (when **tls_automation = true**). **challenge** is **http** (default) or **dns01** (no
inbound port; for tunnels/CGNAT). For **dns01**, set a supported **dns_provider** (MVP: **cloudflare**) and supply the API token from
exactly one of **dns_api_token** (inline), **dns_api_token_env** (name of an environment variable), or **dns_api_token_file** +
**dns_api_token_key** (a dotenv file rcvd parses; a relative path resolves next to the config file). Setting more than one token source
is a startup error.

**[blocklists]**: DNS filtering. **enabled** (default **true**) turns filtering on or off. **files** is a list of local blocklist
files, each a plain domain list (preferred) or a hosts-file (auto-detected); wildcard entries (**\*.example.com**) are supported.
**update_urls** lists remote blocklists to fetch. A matched name is answered without leaving the host.

**[allowlist]**: Default-deny name filtering; off by default. **enabled** turns it on. **mode** is required and must be
**default-deny** (**exempt** is reserved and rejected). **files** is a required list of one or more plain domain lists; entries from
all files are merged. **example.com** allows the apex and every name below it; **\*.example.com** allows names below it but not the
apex; **=api.example.com** allows only this subdomain. The optional **qtypes** list (e.g. **["A", "AAAA"]**) restricts query types, and
the record types an answer may carry; default is any type. A forwarded or cached answer is also refused when a record, or a CNAME/DNAME
target, falls outside the allowlist or **qtypes**. Bare TLDs, hosts-file lines, underscore labels, and malformed names are rejected at
load time with a **file:line** error. Only names under a listed suffix resolve. Every other name is answered **REFUSED** (with RFC 8914
Extended DNS Error 18, Prohibited, when the query carried EDNS), never forwarded, never cached. It applies to every listener: UDP/TCP
and DoH/DoT/DoQ. The list loads before any listener starts; if it cannot be loaded, **rcvd** exits with status **1** instead of
starting unfiltered. See **BLOCKLISTS AND ALLOWLISTS** below.

**[fallback]**: Multi-upstream health and failover. **phase1_duration_s** (default **300**) is the startup window of aggressive health
checks before settling into steady state. **phase2_failure_threshold** is the number of consecutive failures that marks an upstream
DOWN. **health_check_interval_s** (default **30**) sets the steady-state probe interval. Together these drive the ordered fallback
across the configured **[[upstreams]]**.

**[cache]**: In-memory TTL cache. **enabled** (default **true**) turns caching on or off. **type** selects a preset: **light**,
**standard** (default), or **aggressive** (raises the TTL floor to 300s and the TTL ceiling to 7 days, and enables negative caching and
serve-stale). The preset is mutually exclusive with the manual **ttl_min**/**ttl_max**/**neg_ttl_max**/ **serve_stale_max_s** knobs;
setting both is a startup error.

**[dnssec]**: DNSSEC validation. Enabled by default. By default it validates against the IANA root trust anchor **embedded** in the
binary (the public root KSK digest; no setup needed). **root_key_file** overrides this with an operator-supplied anchor, either IANA
**root-anchors.xml** (DS) or a BIND-style **root.key** (DNSKEY), auto-detected. Point it at the system anchor (e.g.
**/var/lib/unbound/root.key**) so the OS owns trust-anchor updates, including the rare root KSK rollover, which rcvd does not yet track
automatically (RFC 5011).

**[logging]**: **level** is **debug**, **info** (default), **warn**, or **error**. Every log line carries an ISO 8601 / RFC 3339
timestamp in UTC; **timestamp** sets the fractional precision, one of **second** (default), **ms**, or **us**. rcvd logs in text only;
a **format** key other than **text** (e.g. **json**) is rejected at startup. **file** is the log destination: an explicit path, or the
special values **stdout** or **stderr**. When unset it defaults to **/var/log/rcvd/rcvd.log**.

**stats_enabled**: Set to **true** to enable the Unix socket for **-stats**, **-audit**, **-blocklist-reload**, and
**-allowlist-reload**. With it off, none of these can reach the daemon.

See **docs/CONFIG.md** in the source tree for full documentation of all keys.

## BLOCKLISTS AND ALLOWLISTS

A single **rcvd** process may enable **[blocklists]**, **[allowlist]**, both, or neither. Enabling both is a supported combination: it
is **not** a configuration conflict, and **rcvd starts normally** with both filters active. Both are shared by every listener in the
process (Mode 1 UDP/TCP and Mode 2 DoH/DoT/DoQ).

Note that **[blocklists] enabled** defaults to **true**, so a config that adds **[allowlist]** and has no **[blocklists]** section
still runs both filters (the blocklist is simply empty).

Every query is checked in this order; the first step that answers wins:

	1. Malformed query (not exactly one question)  → FORMERR
	2. DDR resolver.arpa (Mode 2 only)              → answered locally
	3. Name NOT under an allowlist suffix, or
	   qtype NOT in allowlist qtypes                → REFUSED (+ EDE 18)
	4. Name on the blocklist                        → NXDOMAIN
	5. Cached answer                                → served from cache
	6. Otherwise                                    → forwarded upstream (encrypted)
	7. Answer (from 5 or 6) outside the allowlist
	   or qtypes                                    → REFUSED (+ EDE 18)

So with both enabled:

- A name outside the allowlist is **REFUSED**, whether or not it is also on the blocklist. It
  counts toward **Denied (allowlist)** in **-stats**, not **Blocked (NXDOMAIN)**.
- A name inside the allowlist that is also on the blocklist gets **NXDOMAIN**: the blocklist wins
  inside allowed suffixes. Use this to carve single hosts out of a broad allowed domain.
- A name inside the allowlist and not on the blocklist resolves normally.
- The same name in both lists is **not** a startup error. The blocklist wins, so the name and
  its subdomains get **NXDOMAIN**. **rcvd** logs one warning line naming each allowlist entry the
  blocklist fully covers, after the background blocklist load finishes and after each
  **-blocklist-reload** or **-allowlist-reload**; the **-allowlist-reload** reply carries the same
  warning. Carving a single host out of an allowed domain does not trigger it.

In none of these cases is a refused or blocked name sent upstream or cached.

The two filters fail differently at startup, on purpose:

- **Blocklist** loads in the background after the listeners start. Until it finishes, nothing is
  blocked and queries resolve normally. A bad blocklist file is logged and skipped.
- **Allowlist** loads before any listener starts. A missing file, invalid line, or empty result
  makes **rcvd** exit with status **1**. It never serves queries without the allowlist in force.

Reloading is independent: **-blocklist-reload** and **-allowlist-reload** each touch only their own list, and a failed allowlist reload
leaves both lists unchanged.

## EXIT STATUS

**0**
	Success.

**1**
	Configuration error (including an allowlist that fails to load at startup), upstream probe
	failure, runtime error, or a failed or unavailable **-allowlist-reload**.

**2**
	Invalid command-line usage (e.g. unexpected positional argument).

## SEE ALSO

**dig(1)**, **dnsmasq(8)**, **systemd-resolved(8)**, **resolvectl(1)**

rcvd source and documentation: **https://rcvd.net**

## HISTORY

rcvd was originally created in 2026 as a privacy-first, encryption-mandatory DNS engine, focusing on the IETF standardized transports:
DoT, DoH, and DoQ

## AUTHORS

Christopher Mosetick	office@cpm.is
