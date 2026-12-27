"""Allow-list of the parameters each plugin accepts from a run request.

Anything not listed here is rejected. Values end up as command-line arguments, so
no text value may start with "-", and file paths and URLs are not accepted.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from typing import Any

Validator = Callable[[Any], Any]


class ParamError(ValueError):
    """A run parameter is unknown or invalid."""


def _int(low: int, high: int) -> Validator:
    def check(value: Any) -> int:
        if isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,9}", str(value)):
            raise ParamError("must be a whole number")
        if not low <= int(value) <= high:
            raise ParamError(f"must be between {low} and {high}")
        return int(value)

    return check


def _bool(value: Any) -> bool:
    if not isinstance(value, bool):
        raise ParamError("must be true or false")
    return value


def _text(pattern: str, hint: str, max_length: int = 256) -> Validator:
    regex = re.compile(pattern)

    def check(value: Any) -> str:
        if not isinstance(value, str):
            raise ParamError("must be text")
        if len(value) > max_length or value.startswith("-") or not regex.fullmatch(value):
            raise ParamError(f"must be {hint}")
        return value

    return check


def _choice(*options: str) -> Validator:
    def check(value: Any) -> str:
        if value not in options:
            raise ParamError(f"must be one of: {', '.join(options)}")
        return value

    return check


def _list(item: Validator, max_items: int = 50) -> Validator:
    def check(value: Any) -> list:
        if not isinstance(value, list) or not 1 <= len(value) <= max_items:
            raise ParamError(f"must be a list of 1 to {max_items} items")
        return [item(v) for v in value]

    return check


_PRINTABLE = r"[^\x00-\x1f\x7f]+"
_ports = _text(
    r"[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*", "ports such as 80,443,8000-8100"
)
_status_codes = _text(r"[0-9]{3}(,[0-9]{3})*", "status codes such as 403,404")
_extensions = _text(r"\.?[A-Za-z0-9]+(,\.?[A-Za-z0-9]+)*", "extensions such as php,html")
_names = _text(r"[A-Za-z0-9_]+([,-][A-Za-z0-9_]+)*", "a comma-separated list of names")
# netexec reads "-u <path>" as a file of usernames, hence no slash.
_username = _text(r"[^\x00-\x1f\x7f/]+", "a username")
_password = _text(_PRINTABLE, "a password that does not start with '-'")
_directory_text = _text(_PRINTABLE, "plain text that does not start with '-'", 1024)
_wordlist = _choice(
    "/opt/drift/wordlists/minimal.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/big.txt",
    "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt",
    "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
)
# Relative names only. nuclei would download and run a template given as a URL.
_templates = _text(
    r"[A-Za-z0-9_]+([./-][A-Za-z0-9_]+)*/?(,[A-Za-z0-9_]+([./-][A-Za-z0-9_]+)*/?)*",
    "template names such as cves/2024",
)
_cloud_profile = _text(r"[A-Za-z0-9_.-]+", "a profile name")
_cloud_provider = _choice("aws", "azure", "gcp")

PLUGIN_PARAMS: dict[str, dict[str, Validator]] = {
    # recon
    "theharvester": {"sources": _names},
    "httpx": {"rate": _int(1, 10_000)},
    "nmap": {"ports": _ports, "top_ports": _int(1, 65535), "rate": _int(1, 10_000)},
    "masscan": {"ports": _ports, "rate": _int(1, 10_000)},
    "naabu": {"ports": _ports, "rate": _int(1, 10_000)},
    "rustscan": {
        "ports": _ports,
        "batch_size": _int(1, 10_000),
        "connect_timeout": _int(100, 60_000),
    },
    # web
    "nuclei": {
        "severities": _text(
            r"(info|low|medium|high|critical)(,(info|low|medium|high|critical))*",
            "severities such as high,critical",
        ),
        "templates": _templates,
        "exclude_templates": _templates,
        "rate": _int(1, 10_000),
    },
    "zap": {"active_scan": _bool},
    "ffuf": {
        "wordlist": _wordlist,
        "filter_codes": _status_codes,
        "extensions": _extensions,
        "rate": _int(1, 10_000),
    },
    "feroxbuster": {
        "wordlist": _wordlist,
        "depth": _int(1, 10),
        "filter_codes": _list(_int(100, 599)),
        "extensions": _extensions,
        "rate_limit": _int(1, 10_000),
    },
    "gobuster": {
        "wordlist": _wordlist,
        "mode": _choice("dir", "vhost"),
        "threads": _int(1, 100),
        "extensions": _extensions,
        "status_codes": _status_codes,
    },
    "katana": {"depth": _int(1, 10), "rate_limit": _int(1, 10_000)},
    # network
    "enum4linux-ng": {"username": _username, "password": _password},
    "smbmap": {"username": _username, "password": _password},
    "netexec": {
        "protocol": _choice("smb", "ssh", "ldap", "winrm", "mssql", "rdp", "wmi", "ftp", "vnc"),
        "username": _username,
        "password": _password,
        "null_session": _bool,
        "module": _text(r"[a-z0-9_]+(-[a-z0-9_]+)*", "a module name"),
    },
    "ldapsearch": {
        "base_dn": _directory_text,
        "bind_dn": _directory_text,
        "password": _password,
        "query": _text(r"\(" + _PRINTABLE + r"\)", "an LDAP filter in parentheses", 1024),
        "port": _int(1, 65535),
    },
    "onesixtyone": {"communities": _list(_text(r"[!-~]+", "a community string", 64))},
    # cloud
    "prowler": {
        "provider": _cloud_provider,
        "aws_profile": _cloud_profile,
        "region": _names,
        "checks": _list(_names),
    },
    "scoutsuite": {"provider": _cloud_provider, "aws_profile": _cloud_profile},
    "cloudsploit": {"provider": _cloud_provider, "plugins": _list(_names)},
}

# Plugins whose target is not a host. Everything else is checked against scope.
_TARGET_KINDS = {
    "sherlock": "username",
    "prowler": "none",
    "scoutsuite": "none",
    "cloudsploit": "none",
}


def target_kind(plugin_name: str) -> str:
    """Return what the plugin's target is: "host", "username" or "none"."""
    return _TARGET_KINDS.get(plugin_name, "host")


def clean_params(plugin_names: Iterable[str], params: dict | None) -> dict:
    """Validate run parameters against every plugin that accepts them.

    ``target`` is passed through; scope checks validate it. Empty values are dropped.
    """
    specs = [PLUGIN_PARAMS.get(name, {}) for name in plugin_names]
    cleaned: dict[str, Any] = {}
    for key, value in (params or {}).items():
        if value is None or value == "":
            continue
        if key == "target":
            cleaned[key] = value
            continue
        validators = [spec[key] for spec in specs if key in spec]
        if not validators:
            raise ParamError(f"Unknown parameter '{key}' for the selected tools")
        for validate in validators:
            try:
                cleaned[key] = validate(value)
            except ParamError as e:
                raise ParamError(f"Parameter '{key}' {e}") from None
    return cleaned


def params_for(plugin_name: str, params: dict) -> dict:
    """Return the validated parameters that belong to one plugin."""
    spec = PLUGIN_PARAMS.get(plugin_name, {})
    return clean_params([plugin_name], {k: v for k, v in params.items() if k in spec})
