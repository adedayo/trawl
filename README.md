<p align="center">
  <img src="docs/logo.svg" alt="Trawl Logo" width="128" height="128" />
</p>

<h1 align="center">Trawl</h1>

<p align="center">
  <strong>Find out what an attacker can see of your organisation - and get told the moment it changes.</strong>
</p>

<p align="center">
  <a href="https://adedayo.github.io/trawl/">Live Demo Page</a> ·
  <a href="#install">Install</a> ·
  <a href="#what-you-get">What you get</a> ·
  <a href="docs/distribution.md">All install options</a> ·
  <a href="docs/development.md">For developers</a> ·
  <a href="#licence">Licence</a>
</p>

<p align="center">
  <a href="https://adedayo.github.io/trawl/">
    <img src="docs/screenshots/executive.png" alt="Trawl Executive View showing Priority Action hero, four-state assessment coverage ring, Up next queue, CISA KEV findings, and regressions" width="900" />
  </a>
</p>

---

Most organisations cannot answer a simple question: *which of our systems can
be reached from the internet right now?* The answer keeps changing. A marketing
team creates a new subdomain. A certificate expires. Someone widens a firewall
rule "temporarily". A repository is made public with a key still in its
history. None of this shows up in a vulnerability report, because nobody knew
to point the scanner at it.

Trawl finds those assets the way an attacker would - from the outside, with no
credentials and no agents - checks them without breaking them, and tells you
when something that used to be fine stops being fine.

It runs entirely on your own machine or your own server. There is no account to
create, no data leaves your infrastructure, and it is free.

## What you get

**A live inventory of your external footprint.** Trawl starts from open
sources - certificate transparency logs, DNS, ASN and WHOIS pivots - and then
confirms what it finds, which does mean connecting to hosts: reading a
certificate requires a TLS handshake with the server presenting it.

Contact is not the thing to avoid. Uncontrolled contact is. Every connection
Trawl makes is deliberate - a specific check, against a specific host, for a
stated reason, recorded in the scan history. It is also ordinary traffic: the
same kind of connection any internet user could make to a service you have
chosen to publish. Discovery leans on open sources first so the volume of
contact stays proportionate to what is being established, and the fuller
checks wait until you have confirmed an asset is yours. Once it is confirmed,
connecting to your own systems is simply due diligence. You cannot get
assurance about a service you refuse to talk to.

**Findings that are ranked honestly.** A vulnerability is prioritised by
whether it is *actually being exploited in the wild* (CISA KEV), how likely
exploitation is (EPSS), and how exposed the asset is - not by a vendor's
severity label. The ranking is a fixed calculation, so two people looking at
the same finding always see the same number.

**Email spoofing protection, checked properly.** SPF, DKIM and DMARC, plus
BIMI, MTA-STS, TLS-RPT and CAA. This is how most organisations get impersonated
and it is usually misconfigured.

**Secrets found before someone else finds them.** Full git-history scanning of
your public repositories. A key deleted in yesterday's commit is still in the
history, and still works.

**Post-Quantum Cryptography (PQC) readiness & CBOM correlation.** Track
external TLS/STARTTLS and SSH hybrid ML-KEM key exchange (via embedded Vantage),
scan public repositories for non-PQC cryptography (via embedded CheckMate), and
import CycloneDX 1.6 CBOMs from private repositories over
`POST /api/v1/crypto/cbom/import`. Correlate wire observations with observed
software versions (OpenSSL, nginx, OpenSSH) and codebase configs under
content-addressed policy packs (`nist-ir-8547`, `cnsa-2.0`, `ncsc-uk`), with
four-state coverage and regression alerts if a host downgrades off hybrid PQC.
AI agents and automation can discover the full contract at
`GET /api/v1/capabilities`.

**Alerts when things get worse, not just when things are new.** This is the
part most tools miss. Trawl compares every check against the last one, so a TLS
downgrade, a weakened DMARC policy, a newly-opened port or a re-exposed secret
raises an alert - even though nothing is technically "new".

**History you can read back.** Every scan is recorded, and so is every change
to every finding: when it first appeared, when its severity moved, when it was
fixed, and when it came back. Open any finding to see its timeline, and compare
two scans to see what is new, what was fixed and what got worse. A change
caused by a scanner upgrade or a threat-feed update is labelled as such, so it
is not mistaken for a change in your estate. See
[docs/findings-history.md](docs/findings-history.md).

**Multiple isolated scan profiles.** Track separate attack surfaces - such as
subsidiaries, staging versus production, or distinct client reviews - inside one
Trawl installation. Each profile keeps its own fail-closed scope authorisation,
scan capability configuration, assets, findings, email posture, and history
while sharing global KEV/EPSS/NVD caches.

**In-app release update notices.** Trawl checks GitHub Releases periodically
(cached for six hours) and shows a dismissible banner when a newer stable
release is available, linking straight to the release notes and downloads. Set
`TRAWL_DISABLE_UPDATE_CHECK=1` to disable update checks in air-gapped
environments.

**Plain-English explanations.** Every finding explains, without jargon, what was
found, why it matters, how someone could abuse it, and what to do about it.
The text is written and reviewed by people, ships with Trawl, and is the same
every time. It works fully offline. An optional AI layer may later add advice
specific to your organisation; it would be advisory only and would never
influence the priority score.

> **What Trawl will not do.** Trawl does connect to hosts - reading a
> certificate or checking a service means talking to it, and port and service
> checks are part of understanding your own attack surface. This is ordinary
> traffic of the kind any internet user could send to a service you have
> published. What Trawl will not do is attack: no exploitation, no credential
> brute-forcing, nothing capable of knocking a service over. The broader
> checks wait until you have approved the asset. And it looks from the outside
> only, so it complements internal vulnerability management rather than
> replacing it. It is not a log platform.

## Install

Two ways to run Trawl. They use the same engine.

### Desktop application

Best for individuals and small teams. No server, no Docker, no configuration -
it keeps its data in a single file under `~/.trawl/`.

**macOS**

```sh
brew install --cask adedayo/tap/trawl
```

**Windows**

Download `Trawl-windows-amd64-installer.exe` (or `arm64`) from the
[latest release](https://github.com/adedayo/trawl/releases/latest) and run it.

The installer is not code-signed, so Windows SmartScreen will warn that the
publisher is unrecognised - choose **More info → Run anyway**. Every release
also publishes a Sigstore signature (`.sig`/`.pem`) and a `SHA256SUMS` file if
you would rather verify the download yourself, and the source is here to build
from if you would rather not trust either.

**Linux**

```sh
sudo apt install ./trawl_*_amd64.deb      # Debian, Ubuntu
sudo dnf install ./trawl-*.x86_64.rpm     # Fedora, RHEL
```

Or download directly from the
[latest release](https://github.com/adedayo/trawl/releases/latest) - macOS
builds are universal, and Linux has an AppImage if you would rather not
install anything.

> **macOS will warn you the first time.** Trawl is free software and is not
> signed with a paid Apple Developer certificate - we are not going to charge
> the community, however indirectly, to fund a $99/year rent to Apple. The
> Homebrew command above handles this for you and needs no workaround. If you
> download the `.dmg` directly, [docs/distribution.md](docs/distribution.md)
> explains what the warning actually means and gives you a one-line fix that
> applies to this app only.

### Self-hosted server

Best for continuous, scheduled monitoring across a team. Runs the engine,
scheduler and dashboard in Docker.

```sh
git clone https://github.com/adedayo/trawl.git
cd trawl
./setup.sh
```

The guided setup asks for your domains, an optional AI provider and where to
send alerts, then starts everything and prints your dashboard URL.

Requires [Docker](https://docs.docker.com/get-docker/) with Compose v2. Full
options, including pre-built container images, are in
[docs/distribution.md](docs/distribution.md).

## Getting started

1. **Add your domains.** Trawl works outward from these.
2. **Review what it finds.** Discovered assets land in a queue. Approve the
   ones that are yours; the rest are never touched.
3. **Let it run.** Scheduled checks build up history, and history is what makes
   regression alerts possible. The first run tells you where you stand; the
   value compounds after that.
4. **Connect alerts.** Slack or any webhook. Alerts are deduplicated and
   routed by category, so it stays quiet until it matters.

## Verifying what you downloaded

Every release publishes a `SHA256SUMS` file, a signature you can check without
any key of ours, and a full software bill of materials. A tool asking for
visibility of your attack surface should be able to prove what it shipped.
Instructions are in [docs/distribution.md](docs/distribution.md#verifying-a-download).

## Getting help

- **Something broken, or a feature you need?**
  [Open an issue](https://github.com/adedayo/trawl/issues).
- **Installation questions** - [docs/distribution.md](docs/distribution.md).
- **Want to contribute or understand the internals** -
  [docs/development.md](docs/development.md).

## Licence

Trawl is released under the [Apache License 2.0](LICENSE). You can use it
commercially, modify it, and run it in production without asking anyone.

Every dependency - engine, desktop app, dashboard and the Docker deployment -
is under an OSI-approved open-source licence, including
[vantage](https://github.com/adedayo/vantage) (BSD-3-Clause), which provides
the DNS, email and delegation assessment. See [NOTICE](NOTICE) for the full
list.
