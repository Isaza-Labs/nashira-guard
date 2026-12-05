"""What the proxy and the forwarder may keep of a refused request.

A refusal is evidence, and evidence travels: into the events file, the signed webhook, the classifier's prompt, the
workflow's stored input and the alert email. So before the first write, the request's own text is cut down to what
the response needs:

  * URLs are rebuilt from parts that validate, never copied. An http(s) URL keeps scheme, host, port and path, with
    each query parameter's value replaced by ``[redacted]`` (the names stay when they look like names; they are what
    an analyst reads). A CONNECT target keeps ``host:port``. Another scheme keeps ``scheme://host[:port]``. Userinfo
    (everything up to the last ``@`` of the authority, however many segments there are), fragments and query values
    are never copied. A target whose host or port does not validate (an out-of-range or non-numeric port, a host
    that is not a name or an address, an authority that does not split cleanly) becomes a fixed summary, so nothing
    of an authority that did not parse is kept. A port is one to five ASCII digits naming 1-65535; anything else
    (a sign, a space, an underscore, a superscript or another script's digits) does not validate.
  * IPv6 literals lose their scope id: Python accepts any text after ``%`` as one, so ``[fe80::1%anything]`` is kept
    as ``[fe80::1]``, in the URL, the host field and the resolved addresses alike.
  * Path segments that carry ``@`` or look like tokens are replaced by ``[redacted]``.
  * Free text (user agent, method, scheme) is cut to printable characters and a length cap, and values that look
    like credentials are replaced: runs of 32 or more token characters; runs of 16 or more that mix letters and
    digits; and whatever follows ``Bearer``, ``Basic``, ``token=``, ``password=`` and similar words.
  * ``${`` is rewritten to ``$ {`` in every text field this module returns (URL, host, user agent, method, scheme),
    after masking, so none of them can read as a ``${secret:…}`` reference downstream. Resolved addresses
    (``address``) are rebuilt from a parsed IP and cannot carry one.

The limits, stated plainly: free text is kept because it is evidence, and no filter over free text can recognise
every credential. A short password, a dictionary-word secret, or a token in a format these patterns do not describe
can pass through the user agent or a path segment. The guarantees are only the structural ones above (no userinfo,
query value or fragment, no unparsed authority, no IPv6 scope text, no ``${``); the rest is reduction, not proof. Anything that must never
leave the host should not be sent through the proxy in the first place.

Standard library only. The proxy and the forwarder both use it, so an events file written by an older proxy is
cleaned again before it leaves the host.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

MARKER = re.compile(r"\$\s*\{", re.IGNORECASE)
TOKENISH = re.compile(r"[A-Za-z0-9+/=_\-.~]{32,}")
# 16+ characters of one token alphabet that mix letters and digits: API keys, session ids, short bearer values.
MIXED = re.compile(r"(?<![A-Za-z0-9_\-])(?=[A-Za-z0-9_\-]*[0-9])(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{16,}")
CREDENTIAL_WORD = re.compile(
    r"(?i)\b(bearer|basic|token|access_token|api[-_]?key|password|passwd|pwd|session|sessionid|auth)"
    r"(\s*[:=]\s*|\s+)([^\s,;&\"']+)")
LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
SCHEME = re.compile(r"[a-z][a-z0-9+.-]{0,15}")
PARAM_NAME = re.compile(r"[A-Za-z0-9_.\-\[\]]{1,64}")
REDACTED = "[redacted]"
UNPARSEABLE = "[unparseable target]"


def neutralize(text: str) -> str:
    """``${`` never survives: ``${secret:x}`` becomes ``$ {secret:x}``, which no resolver reads as a reference."""
    return MARKER.sub("$ {", text)


def _printable(value) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in str(value))


def mask(value: str) -> str:
    """Replace values that look like credentials (see the module docstring for what that covers, and what not)."""
    value = CREDENTIAL_WORD.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", value)
    value = TOKENISH.sub(REDACTED, value)
    return MIXED.sub(REDACTED, value)


def text(value, limit: int) -> str:
    return neutralize(mask(_printable(value)))[:limit]


def user_agent(value, limit: int = 120) -> str:
    """A user agent is free text the caller chose. Keep its shape, drop what looks like a credential."""
    return text(value, limit)


def host(value, limit: int = 255) -> str:
    """A host name or address that validates, or the fixed summary. Never the text around it, and, like every other
    text field, masked and neutralized last."""
    h = _host(_printable(value).strip())
    if h is None:
        return UNPARSEABLE if str(value).strip() else ""
    return text(h, limit)


def address(value):
    """A resolved address as evidence: the IP rebuilt from its parsed value (an IPv6 scope id dropped), or None."""
    raw = _printable(value).strip()
    if not raw or len(raw) > 128:
        return None
    try:
        return str(_unscoped(ipaddress.ip_address(raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw)))
    except ValueError:
        return None


def _unscoped(ip):
    """The address without an IPv6 scope id: the text after ``%`` is whatever the caller wrote."""
    return ipaddress.IPv6Address(int(ip)) if ip.version == 6 else ip


def _host(raw: str):
    if not raw:
        return None
    inner = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
    try:
        ip = _unscoped(ipaddress.ip_address(inner))
        return f"[{ip}]" if ip.version == 6 else str(ip)
    except ValueError:
        pass
    name = raw[:-1] if raw.endswith(".") else raw
    if 0 < len(name) <= 253 and all(LABEL.fullmatch(label) for label in name.split(".")):
        return name.lower()
    return None


def _port(raw: str):
    # ASCII digits only: str.isdigit() also accepts superscripts and other scripts' digits, which int() either
    # rejects (superscript two) or reads as a number (Arabic-Indic). Either way the port does not validate.
    if not (raw.isascii() and raw.isdigit()) or len(raw) > 5:
        return None
    port = int(raw)
    return port if 0 < port < 65536 else None


def _authority(netloc: str):
    """``host[:port]`` from a netloc, after the last ``@``; None unless both parts validate."""
    hostport = netloc.rpartition("@")[2]
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0:
            return None
        h, rest = hostport[:end + 1], hostport[end + 1:]
    else:
        h, sep, rest = hostport.partition(":")
        rest = sep + rest
    h = _host(h)
    if h is None:
        return None
    if not rest:
        return h
    if not rest.startswith(":"):
        return None
    port = _port(rest[1:])
    return None if port is None else f"{h}:{port}"


def _path(path: str) -> str:
    segments = []
    for seg in (path or "/").split("/"):
        segments.append(REDACTED if "@" in seg or MIXED.search(seg) or TOKENISH.search(seg)
                        or CREDENTIAL_WORD.search(seg) else seg)
    return "/".join(segments) or "/"


def url(raw, limit: int = 512) -> str:
    """The URL as evidence, rebuilt from validated parts: never userinfo, a fragment, a query value or an authority
    that did not parse. A parse that fails in any step gives the fixed summary, so the refusal event is still
    written."""
    try:
        return _url(raw, limit)
    except ValueError:
        return UNPARSEABLE


def _url(raw, limit: int) -> str:
    raw = _printable(raw).strip()
    if not raw:
        return ""
    if "://" not in raw:
        # A CONNECT target: host:port and nothing else.
        authority = _authority(raw)
        return text(authority if authority and re.search(r":[0-9]+$", authority) else UNPARSEABLE, limit)
    try:
        u = urlsplit(raw)
    except ValueError:
        return UNPARSEABLE
    scheme = u.scheme.lower()
    if not SCHEME.fullmatch(scheme):
        return UNPARSEABLE
    authority = _authority(u.netloc)
    if authority is None:
        return text(f"{scheme}://{UNPARSEABLE}", limit)
    if scheme not in ("http", "https"):
        return text(f"{scheme}://{authority}", limit)
    out = f"{scheme}://{authority}{_path(u.path)}"
    if u.query:
        keys = [part.split("=", 1)[0] for part in u.query.split("&") if part]
        out += "?" + "&".join(f"{k if PARAM_NAME.fullmatch(k) else REDACTED}={REDACTED}" for k in keys)
    return text(out, limit)
