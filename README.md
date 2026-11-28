# dns-osint-report

A one-command DNS report for a domain, using public records only. It looks
up A, AAAA, MX, NS, TXT, CAA and SOA records — plus the DMARC record on
`_dmarc.<domain>` — and adds a few plain-English findings: is SPF/DMARC
present, is IPv6 configured, does the domain receive mail, and do CAA
records restrict who may issue certificates for it.

- **Public records only.** Everything shown is the same data anyone can get
  with `dig` or `nslookup`. No account, no API key, nothing installed
  beyond Python 3.8+.
- **DNS over HTTPS.** Queries go over HTTPS to Google's resolver, with
  Cloudflare as a fallback — so it works even where plain port-53 DNS is
  filtered.
- **Offline demo.** A bundled sample report (`samples/example.com.json`)
  renders without any network, handy for learning and for testing.

## Usage

No installation needed — Python 3 standard library only.

```sh
python3 dns_osint_report.py example.com
```

Example output (live run against `example.com`):

```
DNS report for example.com
============================

A:
  104.20.23.154
  172.66.147.243

AAAA:
  2606:4700:10::6814:179a
  2606:4700:10::ac42:93f3

MX:
  0 .

NS:
  elliott.ns.cloudflare.com.
  hera.ns.cloudflare.com.

TXT:
  _k2n1y4vw3qtb4skdx9e7dxt97qrmmq9
  v=spf1 -all

CAA: (none)

SOA:
  elliott.ns.cloudflare.com. dns.cloudflare.com. 2421050422 10000 2400 604800 1800

_dmarc TXT:
  v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s

Findings
--------
- SPF record present: v=spf1 -all
- DMARC record present: v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
- Mail is handled by 1 MX host(s).
- IPv6 is configured (2 AAAA record(s)).
- No CAA records — any CA may issue certificates for this domain.
- Authoritative nameservers: elliott.ns.cloudflare.com., hera.ns.cloudflare.com.
```

Other options:

```sh
# Machine-readable output
python3 dns_osint_report.py github.com --json

# Offline demo from the bundled sample (no network needed)
python3 dns_osint_report.py --sample samples/example.com.json

# Longer timeout on a slow connection
python3 dns_osint_report.py example.com --timeout 20
```

## What the findings mean

- **SPF** (`v=spf1 ...` in TXT) lists which mail servers may send mail for
  the domain. Missing SPF makes it easy to forge mail from that domain.
- **DMARC** (TXT on `_dmarc.<domain>`) tells receivers what to do with
  mail that fails SPF/DKIM checks. Without it, spoofed mail has no policy
  to enforce.
- **CAA** restricts which certificate authorities may issue certificates
  for the domain. Without it, any CA may issue one.
- **MX** shows where the domain's mail goes. A domain with no MX records
  does not receive mail.
- **AAAA** shows whether the domain is reachable over IPv6.

## Authorised use only

DNS records are public, but use this tool only on domains you own,
administer, or have permission to audit — or on well-known public domains
for learning. Do not use its output to plan or support an attack on
someone else's infrastructure.

## License

MIT — see [LICENSE](LICENSE).
