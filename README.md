# Drift

Drift runs penetration tests from a web UI. It puts open-source scanners such as Nmap, Nuclei, Subfinder and ffuf behind an enforced scope and a signed authorization, collects what they find in one review queue, and turns the reviewed findings into a report.

> **Only test systems you have written permission to test.** Anything else is illegal in most countries. See the [disclaimer](DISCLAIMER.md).

![The Review screen: hosts on the left, their findings in the middle, the open finding with its evidence on the right, and the output of the running scan below](docs/images/review.png)

*The Review screen, with invented data. [Using Drift](docs/using-drift.md) shows the others.*

## What it does

- **Setup:** records the scope, the exclusions, the dates and the authorization letter. Every target is checked against them before each tool starts.
- **Scan:** runs sets of tools for a goal, and passes what one tool discovers to the next. Scans survive restarts and can be stopped and continued.
- **Review:** lists what the tools report as suggestions. Nothing reaches a report until a person accepts it.
- **Report:** exports PDF, HTML, JSON, CSV and SARIF. A lead approves a version, which never changes afterwards and which the client can download.

It also stores the logins needed for a test, limits people to the engagements they work on, and keeps an audit log that shows tampering.

## Status

Early, and used on few real engagements so far. The automated tests cover the API, the worker and the UI, but replace the scanners with recorded or invented output. Try the tools on a target of your own before you rely on them. Tools marked *experimental* have not been checked against real output at all.

The [threat model](THREAT_MODEL.md) lists known gaps. Read it before you put Drift on a network you do not control.

## Quick start

You need a Linux machine (x86-64) with about 40 GB of free disk space, Git, Python 3 and OpenSSL. The script installs Docker if it is missing, for which it needs `sudo`.

```bash
git clone https://github.com/dalt0n0/drift.git
cd drift
bash scripts/setup.sh
```

The first build takes a while. At the end the script prints the address and the password of the `admin` user, once. Open `http://<address>:3000`, sign in and choose a new password.

This setup is for trying Drift. For real work, continue with [Production](docs/setup.md#production).

## Documentation

| Read this | To |
|---|---|
| [Using Drift](docs/using-drift.md) | Run an engagement from scope to report, and see what each role may do |
| [Tools](docs/tools.md) | See every tool, what it needs and which ones send traffic to the target |
| [Setup and operation](docs/setup.md) | Install, configure, update, back up and fix problems |
| [API](docs/api.md) | Use Drift from scripts |
| [Architecture](ARCHITECTURE.md) | Understand how the parts work together |
| [Threat model](THREAT_MODEL.md) | See which attacks are covered and which are not |
| [Contributing](CONTRIBUTING.md) | Set up a development environment and run the tests |
| [Changelog](CHANGELOG.md) | See what changed, and what to do when updating |

More: [security policy](SECURITY.md), [SOC 2 mapping](SOC2_CONTROLS.md), [software bill of materials](SBOM.md), [code of conduct](CODE_OF_CONDUCT.md).

## License

[AGPL-3.0](LICENSE), or any later version. If you change Drift and let others use it over a network, you must offer them your source code.
