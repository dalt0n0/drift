# Using Drift

Work is organised in engagements. Each one has four stages at the top of the screen: Setup, Scan, Review and Report. It opens at the stage the work is in.

The pictures on this page show invented data.

![The list of engagements, with their status, open findings, what needs attention and end date](images/engagements.png)

## Setup

1. **Create the engagement** with its client and dates. Scans are refused before the start date and after the end date.
2. **Add the scope**, one target per line. Put `!` in front of anything that must never be tested.
3. **Upload the authorization letter**, with who signed it and until when it is valid. A lead or admin confirms it.
4. **Add the team.** Add the client too if they should be able to download the report.
5. **Set limits** if you need them: scans at once, requests per second, longest tool run.

Until the letter is confirmed, only tools that are not intrusive run. Some of those do send ordinary requests to the target, so do not start them before you have permission either. [Tools](tools.md) shows which.

![The Setup screen: dates and limits, the confirmed authorization letter and the team at the top, the scope with one exclusion below](images/setup.png)

### Scope

| You enter | It covers |
|---|---|
| `example.com` | The domain and all its subdomains |
| `*.example.com` | All subdomains, but **not `example.com` itself**. Add that on its own line if you may test it too. After `!`, it excludes the domain itself as well |
| `203.0.113.7` | One address |
| `203.0.113.0/24` | A range |
| `https://example.com/shop` | That address and the paths below it, not the rest of the host |

- To scan everything under `*.example.com`, enter it as the target of the scan. Drift looks its subdomains up in public sources and tests those, so include a tool that finds them, such as `subfinder`.
- An exclusion always wins. A range that contains an excluded address is refused as a whole.
- Targets are checked when you request a scan and again before each tool starts. The addresses that a hostname resolves to are checked against the blocked ranges below.
- **Not covered:** a tool resolves hostnames again itself, and may follow links or redirects. If you need a hard guarantee, put an egress firewall on the tools container.

### What is always blocked

No setting or scope allows these:

- `.gov` and `.mil` domains, and `localhost`
- loopback, link-local, carrier-grade NAT, multicast and reserved addresses
- cloud metadata services

The full list is in [`backend/app/core/targets.py`](../backend/app/core/targets.py).

Private addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) are blocked too, until both of these are done:

1. `ALLOW_RFC1918=true` is set in `.env`.
2. A lead or admin ticks **Allow private addresses** when editing the engagement.

### Logins

Logins for the systems under test are stored encrypted. Showing one is recorded in the audit log. Completing or archiving the engagement deletes them.

## Scan

Choose **New scan**, one or more targets, and one or more goals:

| Goal | Tools |
|---|---|
| Find what is exposed | subfinder, assetfinder, dnsx, httpx |
| Map open services | naabu, nmap, httpx |
| Check web applications | httpx, katana, nuclei, nikto, ffuf |
| Review TLS | sslyze, testssl |
| Check an internal network | nmap, enum4linux-ng, smbmap, netexec, ldapsearch |
| Choose single tools | Any combination |

![Planning a scan: targets, goals, speed and options on the left. On the right, the tools that will run in order, and one that will not, with the reason](images/new-scan.png)

The right side is checked by the server, by the same rules that apply during the scan. It shows which tools will run, in which order and how fast, and which will not and why. The scan starts without those. It cannot know everything beforehand: names are looked up when a tool starts, and a tool is skipped if the ones before it found nothing for it.

- **Targets:** tick entries of the scope, or add a host, address, range or URL inside it, up to 50. Known hosts and websites are suggested. Tools that cannot take a range test the hosts that others find in it.
- **Speed:** *Gentle* is at most 10 requests a second for each tool, or half the engagement's limit if that is less. *Normal* is the engagement's limit, or the default of each tool. [Some tools cannot be slowed down](tools.md#requests-per-second).

- **Also test what earlier tools discover** passes new hosts and addresses on to the next tools, as long as they are in scope. Each tool gets at most 100 targets.
- **Leave out every tool that needs the authorization letter** also works when the letter is confirmed.
- A scan is not lost when Drift restarts.

![A running scan: when each tool ran and how it ended, the live output below, and facts about the scan on the right. The site refused requests of one tool](images/scan.png)

Each bar shows when a tool ran. A coloured mark on it means that new findings were saved at that moment. Choose a tool to see its own output, findings and files. Scans from before Drift recorded these times show the tools without bars.

You can leave the page during a scan. The line at the bottom of the screen shows its progress. **Stop** ends the running tool and keeps the results so far.

### When a tool fails

The scan goes on with the next tool. Choose the failed one to see why it failed and what to do next. When the scan has ended, **Continue** runs the tools that did not succeed. Tools that did are not repeated.

- Untick a tool to leave it out. It then no longer makes the scan count as failed.
- Set **Requests per second** to go slower. This helps if the site refused requests. The engagement's own limit always applies too, and [some tools cannot be slowed down](tools.md#requests-per-second).


## Review

Tools only suggest findings. Decide on each one: suggestions, false positives and merged duplicates stay out of reports. Everything else is included, also what is remediated or an accepted risk.

![The Review screen: hosts on the left, their findings in the middle, the open finding with its evidence on the right, and the output of the running scan below](images/review.png)

| Key | Does |
|---|---|
| `J` / `K` | Next / previous finding |
| `C` | Confirm |
| `O` | Open |
| `F` | False positive |
| `R` | Remediated |
| `U` | Undo the last decision |

You can also select several findings to change them together, merge duplicates, assign them, add your own, and test one again with the same tool after the client fixed it. A later scan recognises findings it has seen before.

**Targets** lists the discovered hosts, services and URLs. **Import results** there reads XML files from Nmap, Burp and Nessus, up to 50 MB.

![The Targets screen: hosts, services, web servers and pages, with the tools that found them](images/targets.png)

## Report

Write the summary, methodology and conclusion. Then choose a kind and format:

| Kind | For |
|---|---|
| Executive | Readers who are not technical |
| Technical | The people who fix things |
| Client | The client. Leaves out internal notes and details |

![The Report screen: summary, methodology and conclusion, then the choice of version, kind and format](images/report.png)

**Approve**, for leads and admins, freezes the text, scope and findings as a numbered version. Clients on the engagement can download it at once. It cannot be changed or withdrawn, but you can approve a new version.

## Roles

| Role | May |
|---|---|
| `admin` | Everything, including people and the audit log |
| `lead` | See every engagement, confirm letters, allow private addresses, approve reports |
| `tester` | Create engagements, and work on those they own or were added to |
| `viewer` | Read the engagements they were added to, without stored logins |
| `client_readonly` | Download approved client reports of the engagements they were added to |

Each role can also do what the ones below it can. An engagement you have no access to is reported as not found.

Everyone can turn on two-step sign-in, end sessions and create API keys under their account.
