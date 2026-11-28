#!/usr/bin/env python3
"""dns-osint-report — one-command DNS report for a domain, public records only.

Queries the public DNS records of a domain (A, AAAA, MX, NS, TXT, CAA, SOA)
and prints a tidy report, plus a few plain-English findings (SPF/DMARC/CAA
presence, IPv6, mail setup). It reads public records only — the same data
anyone can look up with `dig` or `nslookup`.

How it works: DNS over HTTPS (DoH) via the standard library (`urllib`),
Google's resolver first with Cloudflare as a fallback. No API key, no
account, nothing installed beyond Python 3.8+.

Authorised use only: run this against domains you own, administer, or have
permission to audit — or against well-known public domains for learning.
DNS records are public, but using the output to plan an attack on someone
else's infrastructure is not authorised use.
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.0.0"

# DNS record types queried, in display order.
RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA"]

# DoH endpoints tried in order (JSON API). Both are public, no key needed.
DOH_ENDPOINTS = [
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
]

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,63}$"
)


def valid_domain(domain):
    """Return True for a plausible public domain name (no IPs, no wildcards)."""
    return bool(DOMAIN_RE.match(domain))


def doh_query(name, rtype, timeout=10):
    """Query one record type over DNS-over-HTTPS. Returns a list of strings.

    Tries each DoH endpoint in turn. Raises RuntimeError if all fail.
    """
    params = urllib.parse.urlencode({"name": name, "type": rtype})
    last_error = None
    for base in DOH_ENDPOINTS:
        url = base + "?" + params
        req = urllib.request.Request(
            url, headers={"Accept": "application/dns-json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.load(resp)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            last_error = exc
            continue
        if data.get("Status") != 0:
            # NXDOMAIN (3) and friends: the name/type simply has no answer.
            return []
        answers = []
        for ans in data.get("Answer", []):
            if ans.get("type") in (1, 2, 5, 6, 15, 16, 28, 257):
                value = ans["data"].strip()
                if ans.get("type") == 16:  # TXT: strip the quotes DoH adds
                    value = value.strip('"')
                answers.append(value)
        return sorted(set(answers))
    raise RuntimeError(
        "all DNS-over-HTTPS resolvers failed: %s" % last_error
    )


def fetch_report(domain, timeout=10):
    """Fetch every record type for a domain. Returns a dict of findings."""
    report = {"domain": domain, "records": {}}
    for rtype in RECORD_TYPES:
        report["records"][rtype] = doh_query(domain, rtype, timeout)
    # DMARC lives on a subdomain: _dmarc.<domain>
    report["records"]["DMARC"] = doh_query(
        "_dmarc." + domain, "TXT", timeout
    )
    report["findings"] = analyse(domain, report["records"])
    return report


def analyse(domain, records):
    """Plain-English findings from the raw records."""
    findings = []
    txt = records.get("TXT", [])
    spf = [t for t in txt if t.startswith("v=spf1")]
    if spf:
        findings.append("SPF record present: %s" % spf[0])
    else:
        findings.append(
            "No SPF record — anyone can forge mail claiming to be @%s." % domain
        )
    dmarc = records.get("DMARC", [])
    if dmarc:
        findings.append("DMARC record present: %s" % dmarc[0])
    else:
        findings.append(
            "No DMARC record on _dmarc.%s — spoofed mail has no policy to "
            "enforce." % domain
        )
    mx = records.get("MX", [])
    if mx:
        findings.append("Mail is handled by %d MX host(s)." % len(mx))
    else:
        findings.append("No MX records — this domain does not receive mail.")
    if records.get("AAAA"):
        findings.append("IPv6 is configured (%d AAAA record(s))."
                        % len(records["AAAA"]))
    else:
        findings.append("No AAAA records — IPv4 only.")
    caa = records.get("CAA", [])
    if caa:
        findings.append("CAA record(s) restrict which CAs may issue "
                        "certificates: %s" % "; ".join(caa))
    else:
        findings.append("No CAA records — any CA may issue certificates "
                        "for this domain.")
    ns = records.get("NS", [])
    if ns:
        findings.append("Authoritative nameservers: %s" % ", ".join(ns))
    return findings


def render_text(report):
    """Render the report as human-readable text."""
    lines = []
    lines.append("DNS report for %s" % report["domain"])
    lines.append("=" * (15 + len(report["domain"])))
    lines.append("")
    for rtype in RECORD_TYPES + ["DMARC"]:
        values = report["records"].get(rtype, [])
        label = "_dmarc TXT" if rtype == "DMARC" else rtype
        if values:
            lines.append("%s:" % label)
            for value in values:
                lines.append("  %s" % value)
        else:
            lines.append("%s: (none)" % label)
        lines.append("")
    lines.append("Findings")
    lines.append("--------")
    for finding in report["findings"]:
        lines.append("- %s" % finding)
    return "\n".join(lines) + "\n"


def load_sample(path):
    """Load a bundled sample report (offline demo, no network)."""
    with open(path, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    report["findings"] = analyse(report["domain"], report["records"])
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="One-command DNS report for a domain (public records "
                    "only): A, AAAA, MX, NS, TXT, CAA, SOA, plus DMARC.",
        epilog="Authorised use only: audit domains you own or have "
               "permission to test, or public domains for learning.",
    )
    parser.add_argument("domain", nargs="?",
                        help="domain to report on, e.g. example.com")
    parser.add_argument("--sample", metavar="FILE",
                        help="render a bundled sample report instead of "
                             "querying live DNS (offline demo)")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    parser.add_argument("--timeout", type=int, default=10,
                        help="DNS query timeout in seconds (default: 10)")
    parser.add_argument("--version", action="version",
                        version="dns-osint-report " + VERSION)
    args = parser.parse_args(argv)

    if args.sample:
        try:
            report = load_sample(args.sample)
        except (OSError, ValueError) as exc:
            print("error: cannot load sample file: %s" % exc,
                  file=sys.stderr)
            return 2
    else:
        if not args.domain:
            parser.error("a domain is required (or use --sample)")
        domain = args.domain.strip().lower().rstrip(".")
        if not valid_domain(domain):
            print("error: %r is not a valid public domain name" % domain,
                  file=sys.stderr)
            return 2
        try:
            report = fetch_report(domain, timeout=args.timeout)
        except RuntimeError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
