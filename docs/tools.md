# Tools

The scanners run in a container of their own, `tools`. Most are installed in their newest version when that image is built, so versions differ between installations. The version numbers in `GET /api/modules` are fixed values in the code, not what is installed.

Check that all programs are there:

```bash
DC="docker compose -f deploy/docker-compose.yml --env-file .env"
$DC exec worker python -m app.cli check-tools
```

*Experimental* tools have not been checked against real output. Compare their results with the raw output of the scan.

## Without a confirmed authorization letter

These tools are not marked intrusive, so they run before the letter is confirmed. **That does not mean they leave the target alone.** Get permission first for those that contact it.

| Tool | Does | Contacts the target |
|---|---|---|
| `subfinder` | Finds subdomains in public sources | No |
| `assetfinder` | Finds related domains in public sources | No |
| `amass` *(experimental)* | Finds subdomains in public sources | No |
| `gau` | Finds known URLs in web archives | No |
| `waybackurls` | Finds known URLs in the Wayback Machine | No |
| `theharvester` *(experimental)* | Finds email addresses and names in public sources | No |
| `sherlock` *(experimental)* | Looks for a username on public sites. Takes a username instead of a target | No |
| `dnsx` | Resolves names | Only its DNS servers |
| `httpx` | Finds live web servers and what they run | Yes |
| `katana` | Crawls a site by following links. It does not fill in forms | Yes |
| `sslyze` | Checks TLS settings | Yes |
| `testssl` | Checks TLS settings and known TLS weaknesses | Yes |

## With a confirmed authorization letter

| Tool | Does |
|---|---|
| `nmap` | Finds open ports and the services behind them |
| `masscan` | Finds open ports in large ranges |
| `naabu` | Finds open ports |
| `rustscan` | Finds open ports |
| `nuclei` | Checks for known weaknesses with community templates |
| `nikto` | Checks web servers for known problems |
| `ffuf` | Guesses paths from a wordlist |
| `feroxbuster` | Guesses paths, also inside the folders it finds |
| `gobuster` | Guesses paths or virtual hosts |
| `wapiti` *(experimental)* | Looks for weaknesses in web applications |
| `zap` *(experimental)* | Scans web applications, with or without active attacks |
| `enum4linux-ng` | Reads users, shares and policies from Windows and Samba |
| `smbmap` | Lists shares and what a login may do with them |
| `netexec` | Tests logins and services such as SMB, WinRM, LDAP and SSH |
| `ldapsearch` | Reads a directory server |
| `onesixtyone` | Tries SNMP community strings |

## Requests per second

If an engagement has this limit, Drift passes it to `httpx`, `katana`, `nmap`, `masscan`, `naabu`, `nuclei`, `ffuf` and `feroxbuster`. Other tools have no such setting:

- Intrusive ones do not run. That includes `nikto`, which is part of the goal *Check web applications*. The check before a scan says so.
- `sslyze` and `testssl` run without the limit.

The limit counts for each tool. Two scans at once can send twice as much.

When you plan or continue a scan, you can set a lower limit for that scan. It reaches the same tools. Without a limit on the engagement, all others, also the intrusive ones, run at their own speed.

Slow scans take long. At 10 requests a second, expect about 2 minutes for each host with `nmap`, 5 with `naabu`, and 25 for each website with `nuclei`. These three get more time when they are slowed down, up to 4 hours. The engagement's *Longest tool run* still ends them earlier. Other tools keep their usual time limit, so a long word list may not be finished.

`ffuf`, `feroxbuster`, `gobuster` and `katana` count as failed if the site answers at least five requests with 429 (too many requests), because those pages were not tested. What they found before is kept. Other tools do not report such refusals, and `ffuf` can miss them if the site allows only a few requests at once.

## Cloud tools

`ENABLE_CLOUD_MODULES=true` adds `prowler`, `scoutsuite` and `cloudsploit` to the list. **They do not work yet:** the tools image contains neither the programs nor a way to give them cloud credentials.

## Update the scanners

`scripts/update.sh` does not rebuild the tools image. To get newer scanners and Nuclei templates, make sure that no scan is running, and then:

```bash
DC="docker compose -f deploy/docker-compose.yml --env-file .env"
$DC build --pull --no-cache tools
$DC up -d tools
```

This takes a while. The build fails if a program is missing, and the old container keeps running.
