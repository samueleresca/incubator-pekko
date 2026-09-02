# Apache Pekko — Threat Model


## 1. Introduction

- **Purpose**: give triagers and scanning tools a citable basis for classifying
  security findings against Apache Pekko.
- **Target audience**: vulnerability reporters, PMC triagers, and automated
  security-scanning agents.
- **Version / commit**: `83fc684e`, `main`. Reviewed by the Pekko PMC, 2026-08-27; all
  thirteen questions this document was drafted around are now answered.
- **Version binding**: this model is versioned alongside the project. A report
  against Pekko version *N* is triaged against the model as it stood at *N*, not
  against `main`.
- **Document coexistence**: [`SECURITY.md`](https://github.com/apache/pekko/blob/main/SECURITY.md)
  is canonical for the *reporting policy*; this document is canonical for *scope and
  triage*; `docs/src/main/paradox/security/index.md` indexes security announcements
  on the documentation site. Each links to the others rather than restating them.

## 2. Scope

**In scope** — the `apache/pekko` core toolkit: `actor`/`actor-typed`, classic IO
(`org.apache.pekko.io`), `remote` (Artery and classic/netty transports), `cluster`
and its sharding/singleton/metrics submodules, `distributed-data`,
`serialization-jackson`/`jackson3`, the shaded `protobuf-v3` wire codec, `stream`,
`persistence`, `pki`, `discovery`, and `osgi`.

**Out of scope**:

- Test kits, benchmarks, and build/docs tooling (`*-testkit`, `bench-jmh`, `docs`,
  `project`, `scripts`, `legal`, `plugins`, `bill-of-materials`) — not part of the
  security-supported surface.
- Other Apache Pekko deliverables (Pekko Management, Pekko HTTP, Pekko gRPC, Pekko
  Connectors, Pekko Projection, persistence plugins) ship from their own
  repositories and aren't enumerated here — this is a coverage limit, not a
  standing limit: they're reported and triaged the same way.
- `kubernetes/` in this repo is test-cluster provisioning tooling (four files), not
  a build module or a Kubernetes-functionality surface — that functionality lives in
  Pekko Management.

## 3. Background / System Overview

Apache Pekko is a Scala/Java toolkit for concurrent, distributed, message-driven
applications built on the actor model. An `ActorSystem` can address actors on
remote nodes as if local; a cluster of systems adds membership, sharding,
singletons, and replicated data (`distributed-data`). **The network is part of the
programming model, not incidental to it** — most of this model follows from where
Pekko assumes that network sits.

**Component families and their network/file exposure:**

| Family | Entry point | Leaves the process? |
|---|---|---|
| Actor core | `ActorSystem`, `ActorRef` | no |
| Classic IO | `IO(Tcp)`, `IO(Udp)`, `IO(Dns)` | network, if the app binds |
| Remoting | Artery (`tcp`/`tls-tcp`/`aeron-udp`); classic netty (deprecated, supported) | network — primary surface |
| Cluster | gossip, membership, sharding | network (via remoting) |
| Distributed data | CRDT replication | network (via remoting) |
| Serialization | `Serializer` SPI | deserializes network bytes — critical |
| Streams | `Tcp`, `TLS`, `FileIO`, `Framing` | network/filesystem, if used |
| Persistence | journal/snapshot plugin SPI | storage backend |
| PKI | PEM/keystore parsing | reads files |
| Discovery | service-discovery SPI | network/DNS |

**Primary trust boundary — the remoting network boundary:**

> "An `ActorSystem` should not be exposed via Pekko Cluster or Pekko Remote over
> plain Aeron/UDP or TCP to an untrusted network, such as the Internet... If that is
> not considered enough protection, TLS with mutual authentication should be
> enabled." — `remote-security.md`

> "As soon as an actor system can connect to another remotely, it may in principle
> send any possible message to any actor contained within that remote system." —
> `remote-security.md`

**Association is the security decision; once a peer is associated, it is inside.**
"Associated" means *authenticated* — on the default `tcp` transport, association is
a single unauthenticated handshake that establishes no identity. Trusted-peer
standing comes from the operator's admission decision (network isolation, or a
cluster-PKI certificate on `tls-tcp`), not from the wire protocol itself.

**Environment assumptions that don't fit elsewhere:**

- **Clock**: failure detection and gossip do not depend on a peer's clock — the
  failure detector reads only the local clock, and gossip ordering uses logical
  `VectorClock` counters, not timestamps. The one exception is `LWWRegister`/
  `LWWMap` in `distributed-data`, which merge by wall-clock timestamp and so do
  assume reasonably synchronized clocks across writers; the type's own scaladoc
  states that constraint directly. A cluster member with a skewed or adversarial
  clock is already out of model under the no-Byzantine-peer stance (see Threats
  and Mitigations, 14); LWW divergence under clock skew is a documented
  trade-off of that data type, not a defect.
- **Entropy**: `random-number-generator` defaults to the platform `SecureRandom`,
  which Pekko's docs call the recommended setting; `SHA1PRNG` is a legacy option
  that draws a single seed at startup and never reseeds, where the platform
  default mixes fresh kernel randomness into every request. The
  `-Djava.security.egd=file:/dev/urandom` workaround addresses `/dev/random`
  blocking on older kernels with little entropy — current kernels do not block
  once the pool is seeded at boot, so it is not a live recommendation. Not a
  finding — see Appendix: Known non-findings. (The PR-review question raised
  against the prior text — that the SHA1PRNG/`urandom` framing looked like a
  possibly outdated, 2014-era recommendation — is resolved: `remote-security.md`
  was corrected upstream in `apache/pekko#3481`, now on `main`, so the posture
  above reflects the current default rather than a contested one.)

## 4. Actors and Assets

| Actor | Description | Trust level |
|---|---|---|
| Embedding application | Constructs the `ActorSystem`, shares the JVM | Fully trusted |
| Operator/deployer | Chooses transport, TLS material, network placement | Trusted for the instance |
| Associated remote peer | Another `ActorSystem` post-handshake | Trusted — no Byzantine model (see Threats and Mitigations, 14) |
| Unassociated network attacker | Can reach the remoting port, not yet authenticated | **Untrusted — in scope pre-association** |
| Upstream data supplier | Attacker-influenced content forwarded into an actor message via the app's own edge | In scope for content-handling defects only |

| Asset | Sensitivity | Notes |
|---|---|---|
| Remoting wire traffic | Critical | Confidentiality/integrity depend entirely on transport choice |
| PKI certificates / key material | Critical | Any cert from the cluster's PKI tree is equivalent to cluster access |
| Persistence journal/snapshot store | Critical | Trusted input — securing it is the operator's job, not Pekko's |
| Configuration (`application.conf`) | Critical | Trusted; may carry secrets via env substitution |
| Logs | High (conditionally) | `SECURITY`-marked entries are signals; debug logging can leak payloads/secrets |

## 5. Goals and Non-Goals

**Goals** (properties Pekko actively provides):

- Java serialization is **disabled by default**, and rejected attempts are logged
  under a `SECURITY` marker.
- Remote deployment is instantiation of an already-present classpath class, **not**
  remote code loading.
- With `enable-allow-list=on`, only listed classes may be remote-deployed.
- With `untrusted-mode=on`, inbound system messages, `PossiblyHarmful` messages,
  remote deployment, and non-allow-listed selections are dropped and logged.
- With `transport=tls-tcp`, mutual authentication is **on by default**.
- Certificate rotation for mTLS in Kubernetes without cluster restart (2.0+).

**Non-goals**:

- Not a sandbox — actors are a concurrency discipline, not an isolation boundary.
- Not an authorization framework — no principal/role/permission model.
- Not a multi-tenancy boundary — all cluster nodes are trusted equally.
- No peer authentication or wire confidentiality on the **default** `tcp`/`aeron-udp`
  transport.
- No intra-cluster authorization once a peer is associated.
- No Byzantine fault tolerance and **no compromised-node detection** anywhere in
  cluster protocols (membership, sharding, singleton, `distributed-data` alike) —
  failure detection answers "is this member responding?", not "is this member
  honest?"
- No protection once `allow-java-serialization` is turned on — Pekko ships no
  serialization filter of its own.
- No defense against a cluster member with a skewed or adversarial clock —
  already covered by the no-Byzantine-peer-model non-goal above; the one place a
  peer's clock value is used at all (`LWWRegister`/`LWWMap`) assumes synchronized
  clocks by design (see Background / System Overview).

## 6. Threats and Mitigations

*(The source document makes no audit-trail or non-repudiation claims, so no threats
of that shape appear below.)*

| ID | Threat | Affected Component | Severity | Mitigation |
|---|---|---|---|---|
| 01 | Unauthenticated peer association on default `tcp` transport — any host reaching the port can attempt association | Artery transport | Critical (if network isolation fails) | Enable `tls-tcp`; firewall remoting to the adjacent network (operator) |
| 02 | Node-identity spoofing — `hostname-verification` defaults `off`, so any cert from the trusted PKI tree authenticates as any node | TLS (`ConfigSSLEngineProvider`) | High | Set `hostname-verification=on` unless hostnames are genuinely dynamic; runtime `SECURITY`-marker warning is emitted either way |
| 03 | DNS/service-discovery response spoofing — `discovery` trusts whatever its configured resolver returns | `discovery` | Medium | Operator trusts/secures the discovery mechanism |
| 04 | No wire integrity on default plaintext `tcp`/`aeron-udp` — neither transport offers an encryption option | Artery transport | Critical (if network isolation fails) | `tls-tcp` is the only integrity control available |
| 05 | Cross-node certificate equivalence — a certificate from the cluster's PKI tree grants access indistinguishable from any other node's | PKI / TLS | High | Scope the PKI tree tightly to the cluster (operator) |
| 06 | JVM deserialization gadget-chain surface reopened when `allow-java-serialization=on`; Pekko integrates no serialization filter | Serialization | Critical | Keep default `off`; if enabled, operator must supply `-Djdk.serialFilter`/`ObjectInputFilter` themselves |
| 07 | Message content or resolved-config secrets written to logs via `log-received-messages`, `log-sent-messages`, `pekko.actor.debug.receive`, `pekko.log-config-on-start` | Actor core / logging | Medium | All default `off` — keep off in production |
| 08 | Default keystore/truststore/key passwords ship as literal `"changeme"` in `reference.conf` | TLS config | High | Replace defaults; `SECURITY`-marker warning fires if they survive into a running system |
| 09 | Disproportionate-cost input — an algorithmic-complexity path where cost grows super-linearly relative to a single message (ordinary volume-based load from a trusted/associated peer is explicitly out of model) | Serialization / remoting | Defect-dependent | Artery bounds frame size (`maximum-frame-size` 256 KiB, `maximum-large-frame-size` 2 MiB) |
| 10 | Node-wide failure via a fatal error (OOM/StackOverflow) on the shared inbound decoder/deserializer stage, which serves every inbound Artery connection through one `MergeHub` | Artery transport | High | Restart-budget circuit breaker: `inbound-max-restarts` (default 5) within `inbound-restart-timeout` (default 5s) tears down the `ActorSystem` rather than looping forever |
| 11 | `PossiblyHarmful` messages (`PoisonPill`, `Kill`) accepted from an associated peer when `untrusted-mode` is off | Remoting | High | Enable `untrusted-mode` (hardening, not a boundary) |
| 12 | Remote deployment lets an associated peer instantiate any classpath actor class with peer-supplied constructor arguments — not code loading, but a real privilege-escalation risk if such a class has a harmful side effect on construction | Remoting (`DaemonMsgCreateSerializer`) | Critical | `enable-allow-list=on` restricts deployable classes |
| 13 | A bypass of `untrusted-mode` or the deployment allow list once enabled (as opposed to the features themselves, which are hardening, not boundaries) | Remoting | High | Treated as a genuine defect at the property's assigned severity, not as hardening |
| 14 | No intra-cluster authorization — any associated peer may address any actor in the system; a misbehaving member is categorically out of scope (no Byzantine-peer model) | Cluster / `distributed-data` / sharding / singleton | By design | None by design — don't mix mutually-distrusting tenants in one cluster |

## 7. Controls Summary

| Control | Status | Related Threat IDs |
|---|---|---|
| Java serialization disabled + rejection logging | Implemented (default) | 06 |
| TLS mutual authentication on `tls-tcp` | Implemented (default when TLS used) | 01, 04 |
| `SECURITY`-marker warnings for weak TLS config / default passwords | Implemented | 02, 08 |
| Artery frame-size bounds | Implemented | 09 |
| Inbound-stream restart budget | Implemented | 10 |
| Firewall remoting port to adjacent network | Recommended (operator) | 01, 04 |
| `hostname-verification=on` | Recommended (operator) | 02 |
| `untrusted-mode=on` / `enable-allow-list=on` | Recommended (operator, hardening only) | 11, 12 |
| Replace default keystore/truststore passwords | Recommended (operator) | 08 |
| Keep debug/message logging off in production | Recommended (operator) | 07 |
| Secure persistence store and PKI material | Recommended (operator) | 05 |
| Custom `-Djdk.serialFilter` if Java serialization must be enabled | Recommended (operator) | 06 |
| Supply passwords via environment substitution, never literals in config files | Recommended (operator) | 08 |
| Protect key material files themselves (permissions, provenance) — distinct from scoping the PKI tree | Recommended (operator) | 05 |
| Understand encryption exists only on `tls-tcp` — `tcp` and `aeron-udp` have no encryption option at all | Recommended (operator, awareness) | 04 |
| Never place mutually-distrusting tenants in one cluster | Recommended (operator, design-time) | 14 |

## 8. Conclusion

Pekko's security model centers on **the remoting network boundary being the
operator's responsibility to secure** — defaults are chosen for compatibility with
Pekko's inherited (Akka-derived) deployment base, not as secure-by-default claims.
The two findings that dispose of the largest classes of reports:

1. **The default `tcp` transport is plaintext with no peer authentication.** This is
   by design given the documented network-isolation assumption; a report is only
   in-model if it shows harm reachable *before* association.
2. **There is no Byzantine-peer model anywhere in cluster protocols.** A finding
   whose precondition is "a cluster member misbehaves" is out of model across
   membership, sharding, singleton, and `distributed-data` alike.

Highest-priority open item carried over from the source document: the residual
module in/out split for the Background section's component-family table (`osgi`
is confirmed in-model; the `kubernetes/` directory is confirmed out-of-model as
provisioning tooling — see Provenance below).

**Conditions that would change this model**:

- A change to any default in the Configuration reference below, particularly
  `transport`, `untrusted-mode`, or `allow-java-serialization`.
- A new transport, or a new wire protocol at the remoting layer.
- Any per-peer or per-actor authorization mechanism — that would create an
  intra-cluster trust boundary this model currently says does not exist (14).
- Promotion of an out-of-scope module into the supported surface, or removal of a
  module from it (`osgi` is a candidate for removal — see Provenance).
- A report that cannot be routed to exactly one triage disposition. That is
  evidence of a model gap, not license for an ad-hoc call — see `MODEL-GAP` below.

## Appendix

**Known non-findings (recurring false positives)** — a suppression list for
scanners and triage:

- "Remote deployment permits arbitrary class instantiation" — not RCE absent a way
  to introduce a class; see 12.
- "Remoting transport defaults to plaintext" — by design; see 01/04.
- "`PoisonPill` can be sent remotely to shut down a system" — documented, gated by
  `untrusted-mode`; see 11.
- "`hostname-verification` is disabled by default" — known, documented trade-off
  for dynamic-hostname deployments; see 02.
- "SHA1PRNG with `/dev/urandom` reuses the seed" — SHA1PRNG is a legacy option;
  the shipped default is `SecureRandom`. See Background / System Overview.
- Findings in test kits, benchmarks, or docs tooling — out of scope per Scope.

### Known misuse patterns

Distinct from "known non-findings" above: these aren't false-positive report
shapes, they're recurring deployment mistakes — the way integrators actually get
hurt even though every one of them is documented as insufficient. Worth citing
back to a reporter or an operator, not to a scanner.

- Exposing remoting or cluster ports to the internet on the theory that TLS or
  `untrusted-mode` alone makes it safe (neither does — 01, 04, 11).
- Enabling `allow-java-serialization` for prototyping convenience and shipping it
  (06).
- Relying on a service mesh for cluster authentication or encryption — Pekko's
  peer-to-peer addressing has requirements a mesh doesn't satisfy.
- Using cluster membership as a tenancy or privilege boundary (14).
- Enabling TLS but leaving `hostname-verification=off` and assuming per-node
  identity (02).
- Treating actor encapsulation as a confidentiality guarantee within a single JVM
  (see Goals and Non-Goals).

### Configuration reference

Every setting whose default changes the security envelope, with the posture the
PMC assigned it (compatibility default vs. hardening vs. secure default). This is
the table the Controls Summary and the threat mitigations above draw from.

| Setting | Default | Effect | Posture |
|---|---|---|---|
| `pekko.actor.allow-java-serialization` | `off` | On, exposes the full JVM deserialization surface | Secure default (06) |
| `pekko.remote.artery.transport` | `tcp` | Plaintext — no peer auth, no confidentiality | Compatibility default (01, 04) |
| `…ssl.config-ssl-engine.require-mutual-authentication` | `on` | Both ends present certificates | Secure default |
| `…ssl.config-ssl-engine.hostname-verification` | `off` | Any cert from the trusted PKI authenticates regardless of host | Compatibility default, runtime-warned (02) |
| `pekko.remote.artery.untrusted-mode` | `off` | Blocks inbound system/`PossiblyHarmful` messages, remote deployment, remote DeathWatch | Hardening, operator's call (11) |
| `pekko.remote.artery.trusted-selection-paths` | `[]` | Allow-list of actor paths reachable under untrusted mode | Follows `untrusted-mode` |
| `pekko.remote.deployment.enable-allow-list` | `off` | Restricts which actor classes a peer may remote-deploy | Hardening, operator's call (12) |
| `pekko.remote.classic.untrusted-mode` / `trusted-selection-paths` / `netty.tcp.enable-ssl` | `off` / `[]` / `false` | Classic-remoting equivalents of the artery settings above | Same postures — classic remoting is deprecated but still supported |
| `pekko.actor.serialize-messages` / `serialize-creators` | `off` | Forces serialization round-trips for testing | Not a security knob |

**Posture, stated plainly**: Pekko's defaults are compatibility choices inherited
from its Akka-derived deployment base, not security claims. A report that a
default should be more restrictive is a change request (`BY-DESIGN:
default-configuration`), not a vulnerability — proposals go to the development
list, weighed on compatibility cost and migration path. A report that an
already-enabled control doesn't do what it's documented to do is a genuine defect
at the property's severity, regardless of which value ships as the default.

### Triage disposition taxonomy

A closed set of labels a triager (human or scanning agent) assigns to a report,
each licensed by a specific section of this document rather than by judgment call.

| Disposition | Meaning | Licensed by |
|---|---|---|
| `VALID` | Violates a Goals/Non-Goals property via an in-scope adversary and input from Threats and Mitigations | Actors and Assets, Goals and Non-Goals, Threats and Mitigations |
| `VALID-HARDENING` | No property violated, but the API makes a "Known misuse pattern" (above) easy enough to warrant hardening | Appendix: Known misuse patterns |
| `OUT-OF-MODEL: trusted-input` | Requires control of an input this model marks trusted (config, PEM material, journal/snapshot contents, app-supplied data) | Actors and Assets, Goals and Non-Goals |
| `OUT-OF-MODEL: adversary-not-in-scope` | Requires an associated peer to misbehave, a PKI-tree certificate, or in-JVM code execution | Actors and Assets |
| `OUT-OF-MODEL: unsupported-component` | Lands in an out-of-scope module | Scope |
| `OUT-OF-MODEL: non-default-build` | Only manifests under a non-default setting (most often `allow-java-serialization=on`) | Goals and Non-Goals, Threats and Mitigations |
| `BY-DESIGN: property-disclaimed` | Concerns a non-goal this model explicitly disclaims | Goals and Non-Goals |
| `BY-DESIGN: default-configuration` | Asks that a default be made more restrictive — a change request, not a vulnerability | Goals and Non-Goals |
| `KNOWN-NON-FINDING` | Matches a pattern in "Known non-findings" above | Appendix |
| `MODEL-GAP` | Routable to none of the above — the document itself needs revision | — |

**Typical disposition per threat**, where the reasoning below makes the call
unambiguous (a report can still be argued into a different bucket if it shows
something not anticipated here — that argument is itself a `MODEL-GAP` signal):

| Threat ID | Typical disposition |
|---|---|
| 01 | `BY-DESIGN: property-disclaimed` if it just restates the plaintext default; `VALID` only if harm is shown reachable **pre-association** |
| 02 | `BY-DESIGN: property-disclaimed` — known, documented, warned at runtime |
| 06 | `OUT-OF-MODEL: non-default-build` if it requires `allow-java-serialization=on`; `VALID` (Critical) if deserialization occurs **despite** the default being off |
| 09 / 10 | `VALID` only if cost is shown disproportionate to the input, not merely large; volume-based load from an associated peer is `OUT-OF-MODEL: adversary-not-in-scope` |
| 11 | `VALID-HARDENING` if `untrusted-mode` is off (the flag is opt-in hardening); `VALID` if a message gets through **despite** the flag being on |
| 12 | `KNOWN-NON-FINDING` if it claims arbitrary code loading; `VALID` if a specific on-classpath class with a harmful constructor side effect is named |
| 13 | `VALID` at the underlying property's severity — a bypass of an enabled control is a defect, never hardening |
| 14 | `OUT-OF-MODEL: adversary-not-in-scope` — no Byzantine-peer model exists to violate |

### Provenance

Every claim below is tagged with where it came from, so a reader can tell a
citation from a judgment call from an unconfirmed guess. Tagged at the threat
level rather than the sentence level, to fit the threat-table shape:

- **(documented)** — stated in Pekko's own docs (`remote-security.md`,
  `serialization.md`, `remoting.md`) and cited there directly.
- **(maintainer)** — settled by a Pekko maintainer during review, not written down
  anywhere before that.
- **(inferred)** — the ASF Security team's own reasoning, not yet confirmed by a
  maintainer.

| Threat / claim | Provenance | Note |
|---|---|---|
| 01 — plaintext `tcp` default, no peer auth | documented + maintainer | Default status documented; disposition rules resolved by maintainer ruling |
| 02 — hostname verification off by default | documented | `remote-security.md`, with a runtime warning confirmed |
| 03 — discovery trusts resolver answers | maintainer | Scope of "trusts the answer, not the parsing" clarified in review |
| 04 — no wire integrity absent TLS | documented | `remote-security.md` |
| 05 — PKI-tree certificate equivalence | documented | `remote-security.md` |
| 06 — gadget-chain surface when Java serialization enabled | documented + maintainer | Discouragement documented; operator-owns-the-filter ruling is maintainer |
| 07 — debug logging can leak payloads/secrets | maintainer | Not stated elsewhere before review |
| 08 — default `"changeme"` passwords | maintainer | Confirmed against `reference.conf`, not previously documented as a finding |
| 09 / 10 — disproportionate-cost DoS and node-wide failure | maintainer | Resolved by maintainer ruling; not previously written down |
| 11 — `PossiblyHarmful` gated by untrusted mode | documented | `remote-security.md` |
| 12 — remote deployment is instantiation, not code loading | documented | `remoting.md` |
| 13 — bypass of an enabled control is `VALID`, not hardening | maintainer | Resolved by maintainer ruling |
| 14 — no Byzantine-peer model, generalizes to all cluster protocols | documented + maintainer | Core claim documented; generalization across sharding/singleton/distributed-data confirmed by maintainer ruling |
| Environment assumptions — clock (`LWWRegister`/`LWWMap` wall-clock merge) and entropy (`SecureRandom` default, `SHA1PRNG` legacy) | documented | Clock: `typed/distributed-data.md` and the `LWWRegister` scaladoc. Entropy: `remote-security.md`, corrected upstream in `apache/pekko#3481` (now on `main`) after the PR-review question this document raised against the prior text; no longer contested |
| Module in/out split (Background component table) | **inferred**, except `osgi` and `kubernetes/` | The only claim in this rewrite still unconfirmed — both exceptions were settled by maintainer ruling; the rest of the split remains the ASF Security team's proposal |


**References**:

- [apache/pekko#3478](https://github.com/apache/pekko/pull/3478) — source PR and
  original `THREAT_MODEL.md`
- `remote-security.md`, `serialization.md`, `remoting.md` — Pekko's existing
  security documentation, cited throughout the source
- [`SECURITY.md`](https://github.com/apache/pekko/blob/main/SECURITY.md) — reporting
  policy
