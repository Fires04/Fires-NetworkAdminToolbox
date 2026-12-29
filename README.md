# PyFNetwork

A small personal toolbox combining two kinds of modules into one web UI,
on one host:port:

```
PyFTools/
  cli_scripts/     -- clidescribe-based CLI scripts (run, print output, exit)
  apps/            -- full standalone ASGI web apps, one folder each
  webui/           -- the FastAPI app that ties both together
```

Both are drop-in-a-folder, zero-central-config: add a script or an app
folder and it shows up in the UI automatically, no other code changes.

Everything runs as **one process, one port**. `apps/` modules aren't
spawned as child processes on their own ports and reverse-proxied over
HTTP -- their ASGI application object is imported and mounted directly
into the same process (`webui/mounts.py` + `app.mount(...)`), the same
way you'd mount a router in any Starlette/FastAPI app. No subprocess
supervision, no per-app port, no HTTP hop.

## `cli_scripts/`

`cli_scripts/protocol_tester.py` ("Protocol Tester" in the UI) - a reusable
CLI tester for whether a host actually *speaks* a given application
protocol (OPC UA, HTTP(S), SSH, FTP, SMTP(S), POP3(S), IMAP(S), RDP, SMB,
Modbus TCP, DNS, NTP, or plain TCP), not just whether a port is open. See
`protocol_tester.py --protocols` for the full list, and `-h` for all
options.

For `https`, `--check-chain` goes a step further than the normal
validity/trust check: it fetches the *whole* certificate chain (leaf +
every intermediate) via the system `openssl` CLI -- Python's own `ssl`
module only ever exposes the leaf certificate -- and validates each one
individually, reporting subject/issuer/expiry per hop plus the overall
chain verification result. This is what catches e.g. an expired
intermediate CA, a failure mode that's invisible if you only ever look at
the leaf: `protocol_tester.py -p https --check-chain -v example.com`.

`cli_scripts/virtual_host_tester.py` ("Virtual Host Tester" in the UI) -
fetches a URL from a specific IP while sending a different Host header
(and TLS SNI), the same trick `curl --resolve` uses. For testing what a
virtual host serves on a given backend before flipping DNS/a load
balancer, without editing `/etc/hosts`:
`virtual_host_tester.py example.com 10.0.0.5 -v`.

Follows redirects by default, printing a `⚠` warning at each hop instead
of just reporting the `Location` header and stopping (the common case:
plain HTTP redirecting to HTTPS). A hop that stays on the same hostname
keeps using the IP override; a hop to a different hostname switches to
normal DNS, since forcing an unrelated domain onto that IP would be
misleading. `--no-follow-redirects` reports the first redirect without
chasing it; `--max-redirects` caps how many hops to follow (default 5).

`cli_scripts/virtual_host_screenshot.py` ("Virtual Host Screenshot" in the
UI) - same idea, but renders the page in headless Chromium and returns a
screenshot instead of raw headers/body, for when a text preview isn't
enough (a JS-rendered app, a branded error page, ...). Uses Chromium's
`--host-resolver-rules` flag rather than a custom HTTP client, so it's a
real browser render, not just a fetch:
`virtual_host_screenshot.py example.com 10.0.0.5 --full-page`.

The IP is optional -- leave it out (`virtual_host_screenshot.py
example.com`) and the hostname resolves normally via DNS instead, turning
this into a plain "what does this page look like from here" screenshot
tool, independent of virtual-host testing.

Chromium follows redirects transparently as part of a normal page load;
this walks the redirect chain Chromium hid and prints the same `⚠`
warning per hop (e.g. the http->https upgrade) before the final
screenshot, so it doesn't silently disappear into "it worked."

Also warns about any failed/4xx/5xx subresource (stylesheet, script,
image, ...) -- a page that renders broken/unstyled on a given backend is
usually a 404 there, or an asset on a different hostname our IP override
doesn't apply to. `[OK] HTTP 200` alone doesn't mean the page actually
looks right; these warnings are what explain a broken-looking screenshot
instead of leaving it a mystery.

Needs Playwright + Chromium (`cli_scripts/requirements.txt` +
`playwright install --with-deps chromium`, already wired into the
`Dockerfile`) -- this is the one dependency in the project that isn't
just Python stdlib, and it adds roughly 1GB to the image. Worth it only
because this tool specifically needs a real rendering engine; don't reach
for it as a default way to add tools here.

`cli_scripts/host_report.py` ("Host Report" in the UI) - ping + DNS report
(A, MX records) for a list of hosts/IPs, printed as a table:
`host_report.py example.com 8.8.8.8 mail.example.com`. A/MX lookups are a
small hand-rolled DNS query over UDP (stdlib only, no dnspython), sent to
a single resolver of your choosing (`--resolver`, default: the first
nameserver in `/etc/resolv.conf`) -- useful for checking what an internal/
split-horizon DNS server answers specifically, not just whatever the
system resolver happens to be. Ping shells out to the system `ping`
binary, same as `protocol_tester.py --ping`; `--no-ping` skips it and
only reports DNS.

`--extract` is EXPERIMENTAL: instead of a literal host list, treat the
given argument(s) as one blob of free text and regex-pull out anything
that looks like a hostname (`hostname.tld` / `www.hostname.tld`, requires
an alphabetic TLD) or an IPv4 address --
`host_report.py --extract "web1.example.com (10.0.0.5) is down, cc mx01.example.com"`.
A hand-written pattern like this will both miss unusual real names and
pick up look-alike noise; it's a rough first pass over a log/ticket/email
paste, not a guarantee of completeness or precision.

### Tools that return an image

A clidescribe-based tool can return an image instead of (or alongside)
plain text: call `clidescribe.emit_image(png_bytes)` after computing it.
The web UI (`webui/app.py`, via `clidescribe.extract_image`) picks this up
automatically and renders it inline above the console text -- no
tool-specific web code, same convention as everything else here.

### The `clidescribe` convention

`cli_scripts/clidescribe.py` is a small, dependency-free helper any
argparse-based script in this folder can use to describe itself as JSON:

```python
import clidescribe

def build_parser():
    parser = argparse.ArgumentParser(...)
    parser.add_argument(...)
    clidescribe.add_describe_flag(parser)   # registers --describe
    return parser

def main():
    parser = build_parser()
    if clidescribe.maybe_describe(parser):  # must run BEFORE parse_args()
        return
    args = parser.parse_args()
    ...
```

Any script that does this answers `python3 script.py --describe` with a
JSON schema (name, description, and every argument's flags/type/choices/
default/help/positional/multiple). That's the whole contract -- nothing
web-specific needs to live in the tool itself.

Add a new tool by writing a normal argparse script in `cli_scripts/` and
wiring in those two `clidescribe` calls. It shows up in the web UI
automatically.

A CLI-only flag that doesn't make sense as a web form field (e.g. a "list
choices and exit" flag when the choices already populate an enum dropdown)
can be hidden from the auto-generated form with `clidescribe.hide_from_schema(action)`
while it keeps working normally on the command line.

## `apps/`

Each subfolder of `apps/` with an `app.yaml` manifest is a full standalone
ASGI web app (its own routes, its own dependencies) that gets **mounted
directly into the toolbox's own process** at `/app/<folder-name>/` --
`webui/mounts.py` imports its application object and `webui/app.py` calls
`app.mount(...)`, exactly like mounting a router in any FastAPI project.
No child process, no extra port.

`apps/switch-visualizer/` (from
[NetworkAdminToolbox](https://github.com/Fires04/NetworkAdminToolbox)) is
an example: a FastAPI app (`web.app:app`) with its own `pyproject.toml`.

`apps/cert-tools/` ("Certificate Tools") is three certificate/key
operations in one app, switched between via tabs:

- **Inspect chain** is a certificate chain debugger: drag & drop a
  certificate or a full exported chain bundle (or paste PEM text), or
  point it at a live host/port instead, and it shows the *whole* chain --
  not just the leaf, which is all a plain TLS connection ever exposes --
  as a visual leaf-to-root diagram plus a detail card per certificate
  (validity window, SAN, key usage, basic constraints, key identifiers,
  AIA/CRL URLs, fingerprints, and the full `openssl x509 -text` dump for
  anything not broken out explicitly). It flags expired/not-yet-valid
  certificates *anywhere* in the chain (an expired intermediate is
  invisible if you only ever look at the leaf), an incomplete chain (an
  uploaded bundle whose top certificate's issuer wasn't included), and a
  hostname/SAN mismatch when an expected hostname is given. Chain trust is
  verified against the system CA store either way: live, via the same
  `openssl s_client` connection used to fetch the chain; offline, via
  `openssl verify -untrusted <chain>` against the pinned leaf.
- **Decrypt private key** turns a password-protected RSA key (traditional
  PKCS#1 *or* PKCS#8 -- e.g. the key a Mikrotik router exports for an
  OpenVPN client config) back into a plain PEM.
- **Merge key + cert → .pfx** bundles a private key with its certificate
  (plus an optional intermediate/CA chain) into a single
  password-protected PKCS#12 (`.pfx`) file -- the format Windows/IIS's
  certificate import expects, instead of the three separate PEM files
  OpenSSL normally hands you. Has a "legacy encryption" toggle (`openssl
  pkcs12 -export -legacy`) for older Windows Server/IIS releases that fail
  to import a modern OpenSSL-3-encrypted `.pfx` with no useful error
  message.

All three shell out to the system `openssl` -- chain inspection via
`cert_tools/parser.py` (same approach, but no shared code, as
`cli_scripts/protocol_tester.py --check-chain`), key decrypt/merge via the
separate `cert_tools/keys.py`; passphrases always go in over stdin,
never as a CLI argument.

`apps/panos-filter-builder/` ("PAN-OS Filter Builder") builds a PAN-OS
Traffic log filter (Monitor > Logs > Traffic) from multiple fields --
address, zone, port, app, action, protocol, bytes/packets, session end
reason, user, and a free-form custom field -- combined across as many
filter blocks as needed with AND/OR, instead of hand-typing the query
string. Per-block "join multiple values with AND/OR" reproduces the
GUI's own behavior for repeated values on one field. Address values that
aren't a literal IP/CIDR/range are treated as a named Address/Address-Group
object and quoted accordingly; text values are quoted only when they
actually need it (contain whitespace or other characters PAN-OS wouldn't
parse bare). Everything -- the field catalog, validation, and filter-string
generation -- runs client-side; the FastAPI app just serves the page.
Saved filters live in the browser's own `localStorage`, per browser/device.
Traffic-log fields only for now; extending the same field-catalog/block
builder to other log types (Threat, URL Filtering, ...) is a natural
follow-up, not yet done.

`apps/subnet-map/` ("Subnet Map") visualizes a network's address space as
a bar of proportionally-sized blocks: allocated child subnets in color,
unallocated space as a hatched, clickable "free" gap -- the point being to
answer "where's the room left in this /16" at a glance instead of working
it out by hand, then drop a new subnet of any size straight into a gap
(give it just a prefix length and it's auto-placed, correctly aligned, in
the first gap that fits; or give an exact network address for precise
placement). Any allocated block can be drilled into to subdivide it
further, recursively, with a breadcrumb back up. Multiple independent
root networks are supported side by side. Everything -- CIDR math,
placement/overlap validation, rendering -- runs client-side; the FastAPI
app just serves the page. State lives in the browser's own `localStorage`,
per browser/device (same as panos-filter-builder); Export/Import JSON is
the escape hatch to back it up, move it to another browser, or hand-build
a layout with an AI -- the page's own Help panel has a ready-to-copy
prompt describing the JSON schema and validation rules, so an AI given a
description of an existing subnet layout can produce JSON this app will
import directly.

### Adding an app module

1. Drop the project under `apps/<name>/`, with its own ASGI application
   object exposed somewhere importable (e.g. `web/app.py` defining
   `app = FastAPI(...)`).
2. Add `apps/<name>/app.yaml`:
   ```yaml
   description: "One-line description shown on the toolbox card"
   app: "web.app:app"    # "module.path:attribute" -- the ASGI app object
   ```
3. If it has its own dependencies, wire `pip install ./apps/<name>` (or its
   requirements file) into the `Dockerfile`.

A WSGI-only app (e.g. Flask/Django) can still be mounted by wrapping it in
Starlette's `WSGIMiddleware` before returning it -- ASGI is the common
denominator, not a requirement that every app be written against it.

Since every app's entry-point module is imported into the same process,
two apps that both happened to use an identically-named internal package
(e.g. both had their own top-level `web` package) would collide in
`sys.modules`. Not a concern with how few apps live here today; worth
revisiting if it ever comes up.

`webui/html_rewrite.py` rewrites root-absolute path literals (`fetch('/x')`,
`href="/x"`) in an app's HTML responses so it still works when mounted
under `/app/<name>/` instead of the domain root it assumes -- this is a
property of reusing an app that assumes root deployment, not of how it's
mounted, so it stays regardless of the in-process approach.

## Web UI

```
pip install -r webui/requirements.txt
python3 webui/app.py
```

Then open http://127.0.0.1:5000/. The home page lists CLI tools and web
apps in separate sections, with a search box that filters both live.

### Docker

The whole toolbox (CLI scripts + apps) builds into a single image running
a single process on a single port:

```
docker build -t pyfnetwork-toolbox .
docker run -d -p 5000:5000 pyfnetwork-toolbox
```

or with `docker-compose.yml`:

```
docker compose up -d --build
```

Only the toolbox's own port is exposed -- each app's internal port
(`apps/*/app.yaml`) stays bound to `127.0.0.1` inside the container.

### Public-facing deployment: `PUBLIC_TARGETS_ONLY`

Several tools here connect to a host/IP the caller supplies
(`protocol_tester.py`, `host_report.py`'s ping, `virtual_host_tester.py`,
`virtual_host_screenshot.py`, cert-tools' live-host check) -- fine for a
LAN-only, trusted-technician deployment, but a problem for one exposed to
the public internet without a login: anyone could use this server to probe
or reach into the network it runs on (SSRF).

Set `PUBLIC_TARGETS_ONLY=1` (see `.env.example`) on a deployment that's
reachable from the internet. It restricts every one of those tools to
public (non-private/loopback/link-local/CGNAT/...) targets, resolved and
pinned against DNS rebinding, and turns on a per-client rate limit (5
POST requests/minute) plus a concurrency cap on the web UI, trusting
`X-Forwarded-For`/`X-Real-IP` only from the reverse proxy named in
`TRUSTED_PROXY_IP`. `BLOCKED_TARGET_IPS` additionally blocks specific
addresses/CIDRs, namely this deployment's own public IP(s) -- otherwise a
target resolving back to yourself can hairpin straight back into the LAN.
Leave it unset (default) for a LAN-only deployment, or for local/CLI use --
internal targets stay fully testable there, same as always. See
`cli_scripts/target_guard.py` for the implementation and reasoning.
