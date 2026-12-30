# Legal disclaimer

**Drift is designed exclusively for authorized security testing.**

## Authorized Use Only

You may only use Drift against systems and networks for which you have **explicit written authorization** from the system owner. Unauthorized use may violate:

- The Computer Fraud and Abuse Act (CFAA) - United States
- The Computer Misuse Act - United Kingdom
- Equivalent laws in your jurisdiction

## No Warranty

Drift is provided "AS IS" without warranty of any kind. The authors and contributors are not liable for any damages arising from use or misuse of this software.

## Responsible Disclosure

If you discover a security vulnerability in Drift itself, please report it responsibly as described in the [security policy](SECURITY.md). Do not exploit it.

## Scope Enforcement

Drift includes built-in scope enforcement:
- `.gov` and `.mil` domains, loopback and reserved addresses, and cloud metadata services are always blocked
- Private addresses are blocked until the operator and a lead both allow them
- Intrusive tools need an authorization letter that a lead confirmed
- Scans are recorded in the audit log with the person and the time

These checks have limits: a tool may follow a redirect or resolve a name again by itself. See the [threat model](THREAT_MODEL.md).

**The presence of these controls does not substitute for your legal responsibility to obtain authorization.**
