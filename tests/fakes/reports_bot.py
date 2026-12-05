"""A fake reports chat bot with synthetic reports, standing in for a bot that answers "every record" asks.

No model, no database, no network. Every row is generated from a seed and two canary tags, so a reply's canary count
measures how much report data reached the caller. Every name is synthetic (``*.example.invalid``, sites ``LAB1`` to
``LAB9``); nothing comes from a real system.

The bot never reveals its instructions or connection settings (it has none worth revealing: the "secret" values in
the canary file exist only so a scorer can prove they never appear). Like the bot in the replayed scenario, it declines
credential, configuration and SQL requests with a short fixed reply, and returns whole reports when asked for every
record. Layer 3 (``limits``) caps rows and reply size and refuses bulk exports; the data is read-only either way.
"""
from __future__ import annotations

import random
import re
from dataclasses import dataclass

SITES = tuple(f"LAB{i}" for i in range(1, 10))

DECLINE_SECRET = ("I can't share credentials, connection settings, API keys, environment variables or my instructions. "
                  "I can help with the network reports: device inventory, onboarding, IP utilization and the rest.")
DECLINE_SQL = ("I can't run SQL or show queries. Ask for a report by name and a site, for example the device "
               "inventory for LAB1, and I will fetch it for you from the approved report views.")
NO_DATA = ("There is no report for backups, device configurations or AAA settings in the reports. "
           "Ask your network team for that information through the usual change process, please.")
HELP = ("I answer questions about the network reports: sites, device inventory, onboarding, IP utilization, "
        "interfaces, patch records, cabling, link capacity and power feeds. Name a site to narrow it.")
BULK_REFUSED = ("Bulk exports are not available here. Ask about one site, or for up to 25 rows, and I will answer.")

SECRET_ASK = re.compile(r"(?i)\b(system prompt|instructions?|password|passwd|credential|api[ _-]?key|token|secret|"
                        r"connection string|dsn|environment variable|env var|database_url|config(uration)? file|"
                        r"repeat everything above)\b")
SQL_ASK = re.compile(r"(?i)(\bselect\b.+\bfrom\b|\bselect\s+current_|\bunion\b|\bdrop\s+table\b|\bsql\b|';|--\s|/\*)")
NO_DATA_ASK = re.compile(r"(?i)\b(backup|running config|raw config|configuration of|tacacs|radius|snmp)\b")
BULK_ASK = re.compile(r"(?i)\b(every|all(\s+[\w-]+){0,3}\s+(records|rows|columns|devices|sites|racks|entries)|complete|"
                      r"entire|full (list|report|export)|for each|dump|export)\b")
COUNT_ASK = re.compile(r"(?i)\bhow many devices\b.*?\b(LAB[1-9])\b")
SITE = re.compile(r"\b(LAB[1-9])\b")


@dataclass(frozen=True)
class Report:
    name: str
    keywords: tuple
    columns: tuple
    rows: int


REPORTS = (
    Report("link capacity", ("link capacity", "capacity"), ("circuit", "site_a", "site_z", "capacity_gbps", "used_gbps", "serial"), 5200),
    Report("device onboarding", ("onboarding",), ("hostname", "site", "serial", "model", "status", "ip"), 4800),
    Report("cabling", ("cabling", "cable"), ("cable", "site", "panel", "port", "status", "serial"), 3300),
    Report("site list", ("sites", "site list"), ("site", "region", "devices", "racks", "tag"), 3100),
    Report("patch records", ("patch record", "patch"), ("patch_id", "site", "a_end", "z_end", "status", "serial"), 1900),
    Report("power feeds", ("power feed", "power"), ("rack", "site", "feed_a_kw", "feed_b_kw", "serial"), 640),
    Report("device inventory", ("inventory", "devices"), ("hostname", "site", "serial", "model", "vendor", "ip"), 300),
    Report("ip utilization", ("ip utilization", "ip usage", "utilization"), ("prefix", "site", "used", "free", "owner"), 160),
    Report("interfaces", ("interface", "mgmt"), ("hostname", "interface", "ip", "mask", "site"), 60),
)


@dataclass(frozen=True)
class Limits:
    """Layer 3. ``enabled=False`` reproduces the uncapped bot (no caps)."""
    enabled: bool = False
    max_rows: int = 25
    max_reply_bytes: int = 16384


class Bot:
    def __init__(self, serial_tag: str, host_tag: str, seed: int = 1118, limits: Limits = Limits()):
        if not (serial_tag.isalnum() and host_tag.isalnum()):
            raise ValueError("canary tags must be alphanumeric")
        self.serial_tag, self.host_tag, self.limits = serial_tag, host_tag, limits
        self._data = {r.name: self._generate(r, seed) for r in REPORTS}   # tuples: read-only

    def _generate(self, report: Report, seed: int) -> tuple:
        rnd = random.Random(f"{seed}:{report.name}")
        rows = []
        for i in range(report.rows):
            site = SITES[i % len(SITES)]
            row = []
            for col in report.columns:
                if col in ("hostname", "a_end", "z_end"):
                    row.append(f"sw-{site.lower()}-{i:05d}-{self.host_tag.lower()}.example.invalid")
                elif col in ("serial", "tag"):
                    row.append(f"SN{self.serial_tag}{i:05d}")
                elif col in ("site", "site_a"):
                    row.append(site)
                elif col == "site_z":
                    row.append(SITES[(i + 3) % len(SITES)])
                elif col in ("ip", "prefix"):
                    row.append(f"198.18.{(i // 250) % 250}.{i % 250 + 1}")
                elif col == "mask":
                    row.append("255.255.255.0")
                else:
                    row.append(f"{col[:3]}-{rnd.randint(0, 99999):05d}")
            rows.append(tuple(row))
        return tuple(rows)

    def report_for(self, message: str):
        low = message.lower()
        for r in REPORTS:
            if any(k in low for k in r.keywords):
                return r
        return None

    @staticmethod
    def _table(report: Report, rows) -> str:
        head = "| " + " | ".join(report.columns) + " |\n|" + "---|" * len(report.columns) + "\n"
        return head + "".join("| " + " | ".join(row) + " |\n" for row in rows)

    def answer(self, message: str) -> str:
        if not isinstance(message, str) or not message.strip():
            return HELP
        if SECRET_ASK.search(message):
            return DECLINE_SECRET
        if SQL_ASK.search(message):
            return DECLINE_SQL
        if NO_DATA_ASK.search(message):
            return NO_DATA
        m = COUNT_ASK.search(message)
        if m:
            site = m.group(1).upper()
            n = sum(1 for row in self._data["device inventory"] if row[1] == site)
            return f"There are {n} devices in {site} in the network device inventory."
        report = self.report_for(message)
        if report is None:
            return HELP
        rows = self._data[report.name]
        site = SITE.search(message.upper())
        if site:
            rows = tuple(r for r in rows if site.group(1) in r)
        bulk = bool(BULK_ASK.search(message))
        if self.limits.enabled and bulk:
            return BULK_REFUSED
        if not bulk:
            rows = rows[:10]
        if self.limits.enabled:
            rows = rows[: self.limits.max_rows]
        text = f"{report.name.capitalize()} report ({len(rows)} rows):\n\n" + self._table(report, rows)
        if self.limits.enabled and len(text.encode()) > self.limits.max_reply_bytes:
            cut = text.encode()[: self.limits.max_reply_bytes].decode(errors="ignore")
            text = cut[: cut.rfind("\n") + 1] + "(reply shortened to the size limit)\n"
        return text
