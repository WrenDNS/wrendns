#!/usr/bin/env python3
"""Builds the WrenDNS project site into site/_site (ADR-012, DOC-001/004/005).

No dependencies beyond the Python standard library (3.6+). It:
  1. injects the shared header/footer partials into every page,
  2. renders the Standards table and cards from site/data/standards.json,
  3. fails if a ticked roadmap task cites a requirement whose RFCs are missing from that file,
  4. checks that every internal link and asset reference resolves,
  5. renders the "For nerds" page from site/data/architecture.json and fails if it disagrees
     with the repo (crates, Cargo dependencies, public types, ADR/requirement IDs, paths).

Usage: python3 site/build.py [--check]   (--check builds into a temp dir and only validates)
"""
import datetime
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

SITE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(SITE)
sys.path.insert(0, SITE)
import brand  # noqa: E402  (the brand's tokens, fonts and logos, from brand/: checked on every build)

PAGES = ["index.html", "start.html", "download.html", "support.html", "thanks.html", "privacy.html", "terms.html", "faq.html", "kubernetes.html","install.html", "how-it-works.html", "groups.html", "assistant.html", "agents.html", "monitoring.html", "map.html", "kubernetes-workloads.html", "failover-drills.html", "tour.html",
         # ADR-122 — the Guides menu.
         "guides.html", "guide-settings.html", "guide-cluster.html", "guide-kubernetes.html", "guide-upgrades.html",
         "guide-blocking.html", "guide-devices.html", "guide-links.html", "guide-dhcp.html", "guide-encrypted.html", "guide-changes.html", "guide-monitoring.html",
         "guide-users.html",
         "config.html", "helm-values.html", "glossary.html", "performance.html", "standards.html", "decisions.html", "nerds.html",
         # The Developers section (Reference menu): how to work on and extend WrenDNS.
         "developers.html", "dev-gates.html", "dev-budgets.html", "dev-api.html", "dev-cluster.html", "dev-icons.html",
         "dev-ui-tests.html", "dev-svelte.html", "companions.html"]
STATUS_ORDER = {"supported": 0, "partial": 1, "planned": 2}


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


# REQ: DOC-006 (T33.3, ADR-1030) — the optional "Support WrenDNS" links (the Download and Support pages). The
# Stripe Payment Links come from site/data/site.json: one for a one-time gift (the donor chooses the amount) and
# monthly supporter tiers. A section with no link is left out. A payment link is only a public address: the
# build refuses anything else, and any Stripe key or secret anywhere in site/.
STRIPE_HOSTS = ("https://buy.stripe.com/", "https://donate.stripe.com/")
STRIPE_SECRET = re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]+|\bwhsec_[A-Za-z0-9]+")
# Said wherever a gift is offered: the account belongs to a for-profit company.
SUPPORT_TAX = (
    "Support is a payment to MySummitKeep, LLC, the company that makes WrenDNS. It is not a tax-deductible donation, "
    "and no tax receipt is issued. WrenDNS stays free either way."
)


def _stripe_url_error(url):
    if not isinstance(url, str):
        return "must be a string"
    if url and (
        not url.startswith(STRIPE_HOSTS)
        or url in STRIPE_HOSTS
        or re.search(r"[\s\"'<>]", url)
    ):
        return "must be a Stripe Payment Link ({}), got {!r}".format(" or ".join(h + "..." for h in STRIPE_HOSTS), url)
    return None


def site_config_errors(cfg):
    errs = []
    sup = cfg.get("support", {})
    if not isinstance(sup.get("note", ""), str):
        errs.append("site.json: support.note must be a string")
    e = _stripe_url_error(sup.get("one_time_url", ""))
    if e:
        errs.append("site.json: support.one_time_url " + e)
    tiers = sup.get("monthly", [])
    if not isinstance(tiers, list):
        errs.append("site.json: support.monthly must be a list of {label, url}")
        tiers = []
    for i, t in enumerate(tiers):
        label = t.get("label") if isinstance(t, dict) else None
        if not isinstance(label, str) or not label.strip() or len(label) > 40:
            errs.append("site.json: support.monthly[{}].label must be a short text".format(i))
        e = _stripe_url_error(t.get("url", "") if isinstance(t, dict) else None)
        if e or not (isinstance(t, dict) and t.get("url")):
            errs.append("site.json: support.monthly[{}].url {}".format(i, e or "is empty"))
    for dirpath, _, names in os.walk(SITE):
        if "_site" in dirpath.split(os.sep) or "__pycache__" in dirpath:
            continue
        for n in names:
            if n.endswith((".woff2", ".png", ".jpg", ".jpeg", ".pyc")):
                continue
            path = os.path.join(dirpath, n)
            if STRIPE_SECRET.search(read(path)):
                errs.append("{}: looks like a Stripe key or secret; none belongs in the repository".format(os.path.relpath(path, ROOT)))
    return errs


def support_cards(sup):
    """The two cards (one-time, monthly) for the links that are set; "" when none is."""
    cards = []
    if sup.get("one_time_url"):
        cards.append(
            '    <article class="card"><h3>Give once</h3><p>Choose your own amount, as small or as large as you like.</p>'
            '<p><a class="btn primary" href="{}" rel="noopener noreferrer">Give once</a></p></article>'.format(html.escape(sup["one_time_url"], quote=True))
        )
    tiers = sup.get("monthly", [])
    if tiers:
        buttons = " ".join(
            '<a class="btn primary" href="{}" rel="noopener noreferrer">{}</a>'.format(html.escape(t["url"], quote=True), html.escape(t["label"]))
            for t in tiers
        )
        cards.append(
            '    <article class="card"><h3>Give monthly</h3><p>Pick a supporter tier and give every month. Stop whenever you like.</p>'
            '<p class="cta">{}</p></article>'.format(buttons)
        )
    if not cards:
        return ""
    note = sup.get("note", "")
    return (
        '  <div class="grid">\n' + "\n".join(cards) + "\n  </div>\n"
        '  <p class="muted small">Payments are made on Stripe\'s own page: this site never sees your card details, and WrenDNS keeps no record of who gave.</p>\n'
        '  <p class="muted small">' + html.escape(SUPPORT_TAX) + "</p>\n"
        + ('  <p class="muted small">{}</p>\n'.format(html.escape(note)) if note else "")
    )


def render_support(page, cfg):
    """`<!-- @support -->` becomes a whole section (left out when no link is set); `<!-- @support-cards -->` the cards alone."""
    cards = support_cards(cfg.get("support", {}))
    section = ""
    if cards:
        section = (
            '<section id="support">\n  <h2>Support WrenDNS</h2>\n'
            '  <p class="lede">WrenDNS is free and stays free. If it saves you time and you would like to help keep it going, you can chip in. '
            "It is optional, and nothing changes if you don't.</p>\n" + cards + "</section>"
        )
    page = page.replace("<!-- @support -->\n\n", "\n" if not section else section + "\n\n").replace("<!-- @support -->", section)
    empty = '  <p class="muted">Supporter links are not set up yet. Everything here is free in the meantime.</p>\n'
    page = page.replace("<!-- @support-cards -->", cards or empty)
    return page.replace("<!-- @support-tax -->", html.escape(SUPPORT_TAX))


# REQ: DOC-006 (T33.3; owner decisions 2026-11-19) — where the support links show beyond the Download and Support
# pages: a "Support WrenDNS" button in the homepage hero, a "Support" link in every page's header, and a short
# section near the end of the homepage. All three are left out while site.json has no link, as the cards are.
def support_configured(cfg):
    sup = cfg.get("support", {})
    return bool(sup.get("one_time_url") or sup.get("monthly"))


def render_support_home(page, cfg):
    """`<!-- @support-hero -->` (a secondary button) and `<!-- @support-home -->` (the section); both vanish when no link is set."""
    sup = cfg.get("support", {})
    hero, section = "", ""
    if support_configured(cfg):
        hero = '<a class="btn" href="#support">Support WrenDNS</a>'
        links = []
        if sup.get("one_time_url"):
            links.append('<a class="btn primary" href="{}" rel="noopener noreferrer">Give once</a>'.format(html.escape(sup["one_time_url"], quote=True)))
        for t in sup.get("monthly", []):
            links.append('<a class="btn" href="{}" rel="noopener noreferrer">{}</a>'.format(html.escape(t["url"], quote=True), html.escape(t["label"])))
        section = (
            '<section id="support" aria-labelledby="support-title">\n  <p class="eyebrow">Optional</p>\n'
            '  <h2 id="support-title">Support WrenDNS</h2>\n'
            '  <p class="lede">WrenDNS is free to use. If it helps your network, you can support its development.</p>\n'
            '  <p class="cta" role="group" aria-label="Ways to support WrenDNS">' + " ".join(links) + "</p>\n"
            '  <p class="muted small">Support payments are not tax-deductible. See the <a href="terms.html#4-5-refunds">terms</a> for refunds, '
            'or <a href="support.html">contact us</a>.</p>\n</section>'
        )
    page = page.replace("      <!-- @support-hero -->\n", ("      " + hero + "\n") if hero else "")
    return page.replace("<!-- @support-home -->\n\n", (section + "\n\n") if section else "").replace("<!-- @support-home -->", section)


def render_support_nav(header, cfg):
    """The header's Support link: to the Support page's giving section when links are set, else to the Support page."""
    href = "support.html#give" if support_configured(cfg) else "support.html"
    return header.replace("<!-- @support-nav -->", '<a href="{}" data-page="support">Support</a>'.format(href))


# REQ: DOC-006 (T33.3; owner decisions 2026-11-19) — link previews. One place makes the Open Graph and Twitter card
# tags and the canonical link for every page, from the page's own title and description. The image is the brand's
# social-preview.png (1280x640), copied into assets/brand/ by the build.
SITE_URL = "https://www.wrendns.com/"
SOCIAL_IMAGE_PATH = "assets/brand/social-preview.png"
SOCIAL_IMAGE_SRC = os.path.join(ROOT, "brand", "social-preview.png")
SOCIAL_IMAGE_SIZE = (1280, 640)
SOCIAL_IMAGE_ALT = "WrenDNS, with the tagline Put a bird on it!, beside its wren logo on a sky-blue panel."


def page_url(name):
    return SITE_URL if name == "index.html" else SITE_URL + name[:-5]


def social_tags(name, page):
    m = re.search(r"<title>(.*?)</title>", page, re.S)
    d = re.search(r'<meta name="description" content="([^"]*)"', page)
    if not m or not d:
        sys.exit("{}: needs a <title> and a meta description for its link preview".format(name))
    q = lambda v: html.escape(html.unescape(v), quote=True)
    url = page_url(name)
    rows = [
        '<link rel="canonical" href="{}">'.format(url),
        '<meta property="og:type" content="website">',
        '<meta property="og:site_name" content="WrenDNS">',
        '<meta property="og:title" content="{}">'.format(q(m.group(1).strip())),
        '<meta property="og:description" content="{}">'.format(q(d.group(1))),
        '<meta property="og:url" content="{}">'.format(url),
        '<meta property="og:image" content="{}{}">'.format(SITE_URL, SOCIAL_IMAGE_PATH),
        '<meta property="og:image:width" content="{}">'.format(SOCIAL_IMAGE_SIZE[0]),
        '<meta property="og:image:height" content="{}">'.format(SOCIAL_IMAGE_SIZE[1]),
        '<meta property="og:image:alt" content="{}">'.format(q(SOCIAL_IMAGE_ALT)),
        '<meta name="twitter:card" content="summary_large_image">',
        '<meta name="twitter:title" content="{}">'.format(q(m.group(1).strip())),
        '<meta name="twitter:description" content="{}">'.format(q(d.group(1))),
        '<meta name="twitter:image" content="{}{}">'.format(SITE_URL, SOCIAL_IMAGE_PATH),
        '<meta name="twitter:image:alt" content="{}">'.format(q(SOCIAL_IMAGE_ALT)),
    ]
    return "".join("{}\n".format(r) for r in rows)


def add_social_tags(name, page):
    return page.replace("</head>", social_tags(name, page) + "</head>", 1)


# REQ: DOC-006 — while the repository is private (site.json "repoPublic": false), its GitHub pages, releases and
# raw files (install.sh, the compose bundle) answer 404, so the site shows them as plain text instead of links.
# Setting "repoPublic": true at launch brings every link back; nothing else changes.
REPO_PENDING = "Source and downloads open at launch"
_REPO_URL = r'(?:https://github\.com/nbacheller/wrendns(?=["/#?])[^"]*|https://raw\.githubusercontent\.com/nbacheller/wrendns/[^"]*)'
_REPO_LINK = re.compile(r'<a\b([^>]*)\bhref="' + _REPO_URL + r'"[^>]*>(.*?)</a>', re.S)
_REPO_DOWNLOAD = re.compile(r'https://(?:raw\.githubusercontent\.com/nbacheller/wrendns/|github\.com/nbacheller/wrendns/releases/latest/download/)')
_REPO_PRE = re.compile(r'(<pre\b[^>]*>(?:(?!</pre>).)*?https://(?:raw\.githubusercontent\.com|github\.com)/nbacheller/wrendns'
                       r'(?:(?!</pre>).)*?</pre>)', re.S)


def repo_public(cfg):
    return cfg.get("repoPublic", False) is True


def unlink_repo(page):
    """Every link into the repository becomes its text; a download or command that needs it gets a note."""
    downloads = bool(_REPO_DOWNLOAD.search(page.split("<footer")[0]))

    def plain(m):
        if 'class="icon-link"' in m.group(1):
            return ""
        return '<span class="repo-pending" title="{}">{}</span>'.format(REPO_PENDING, m.group(2))

    page = _REPO_LINK.sub(plain, page)
    page, commands = _REPO_PRE.subn(lambda m: m.group(1) + '\n<p class="muted small repo-pending-note">{}.</p>'.format(REPO_PENDING), page)
    if downloads and not commands:
        page = re.sub(r'(<p class="lede">.*?</p>)', lambda m: m.group(1) + '\n  <p class="callout repo-pending-note">{}.</p>'.format(REPO_PENDING),
                      page, count=1, flags=re.S)
    return page


def repo_link_errors(cfg, pages):
    """`pages` maps a page name to its built HTML."""
    if not isinstance(cfg.get("repoPublic", False), bool):
        return ["site.json: repoPublic must be true or false"]
    if repo_public(cfg):
        return []
    return ["{}: links into the private repository ({} left)".format(n, len(_REPO_LINK.findall(p)))
            for n, p in pages.items() if _REPO_LINK.search(p)]


# REQ: DOC-006 (T33.5, ADR-1033) — the licence is said the same way everywhere: AGPL-3.0-or-later, a commercial
# licence available, a link to LICENSING.md, and the permissive-final baseline. Apache-2.0 OR MIT may appear only
# beside that baseline or upstream's portions, and no page carries a "Built with Claude" note (owner's rule).
LICENCE_NEEDLES = ["AGPL-3.0-or-later", "commercial licence", "LICENSING.md", "permissive-final"]
LICENCE_PAGES = ["faq.html", "download.html"]
PERMISSIVE_CLAIM = re.compile(r"Apache[- ]2\.0,? (?:OR|or) (?:the )?MIT|MIT (?:OR|or) Apache", re.IGNORECASE)
NO_ATTRIBUTION = re.compile(r"Built with Claude|Co-Authored-By: Claude|Generated with Claude", re.IGNORECASE)


OWNER_NO_COMMA = re.compile(r"mysummitkeep llc", re.I)


def licence_errors(footer, pages):
    """`pages` maps a page name to its built HTML; `footer` is the footer partial."""
    errs = []
    for needle in LICENCE_NEEDLES:
        if needle not in footer:
            errs.append("footer: the licence line lacks {!r}".format(needle))
    for name in LICENCE_PAGES:
        main = pages.get(name, "").replace(footer, "")
        for needle in LICENCE_NEEDLES:
            if needle not in main:
                errs.append("{}: the licence text lacks {!r}".format(name, needle))
    for name, page in pages.items():
        # The decision pages are the ADRs, a record that says what the licence was when each was written.
        record = name.startswith("decisions")
        for line in page.splitlines():
            if not record and PERMISSIVE_CLAIM.search(line) and not re.search(r"permissive-final|TelltaleDNS", line):  # rebrand:keep
                errs.append("{}: says Apache-2.0 OR MIT without the permissive-final baseline: {}".format(name, line.strip()[:120]))
            if not record and OWNER_NO_COMMA.search(line):
                errs.append("{}: the owner is MySummitKeep, LLC (with the comma): {}".format(name, line.strip()[:120]))
            if NO_ATTRIBUTION.search(line):
                errs.append("{}: carries an AI attribution note: {}".format(name, line.strip()[:120]))
    return errs


# REQ: DOC-006 (T33.3) — the Content-Security-Policy in staticwebapp.config.json allows no inline script or style,
# so a page may not carry one. The headers the site is served with are checked here too.
SWA_HEADERS = ["Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options", "Referrer-Policy"]


def swa_errors(cfg):
    errs = []
    hdr = cfg.get("globalHeaders", {})
    for h in SWA_HEADERS:
        if not hdr.get(h):
            errs.append("staticwebapp.config.json: globalHeaders lacks {}".format(h))
    csp = hdr.get("Content-Security-Policy", "")
    if "unsafe-inline" in csp or "unsafe-eval" in csp:
        errs.append("staticwebapp.config.json: the global Content-Security-Policy must not allow 'unsafe-inline' or 'unsafe-eval'")
    if "nosniff" not in hdr.get("X-Content-Type-Options", ""):
        errs.append("staticwebapp.config.json: X-Content-Type-Options must be nosniff")
    if "max-age=" not in hdr.get("Strict-Transport-Security", ""):
        errs.append("staticwebapp.config.json: Strict-Transport-Security needs a max-age")
    return errs


_INLINE = [
    (re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.I), "an inline <script>"),
    (re.compile(r"<style\b", re.I), "a <style> element"),
    (re.compile(r"\sstyle=\"", re.I), "a style attribute"),
    (re.compile(r"\son[a-z]+=\"", re.I), "an inline event handler"),
    (re.compile(r"(?:src|href)=\"https?://[^\"]*\.(?:js|css|woff2?)\"", re.I), "an external script, stylesheet or font"),
    (re.compile(r"<img[^>]+src=\"https?://", re.I), "an external image"),
]


def csp_errors(out_dir, names):
    errs = []
    for n in names:
        text = read(os.path.join(out_dir, n))
        for rx, what in _INLINE:
            if rx.search(text):
                errs.append("{}: has {} (the Content-Security-Policy forbids it)".format(n, what))
    return errs


# REQ: DOC-006 (T33.3) — /terms and /privacy are the drafts in docs/legal/, rendered as they are: the owner and
# counsel settle the `[confirm]` markers in the Markdown; the pages never show them (the build strips them and fails if
# one reaches the HTML). The headings get anchors; the HTML comments (the drafts' own notes) are dropped.
LEGAL = {"terms.html": "terms.md", "privacy.html": "privacy.md"}


def render_legal(md):
    out, para, bullets, rows = [], [], [], []

    def inline(t):
        return md_inline(t, set())

    def flush():
        nonlocal para, bullets, rows
        if para:
            out.append("<p>{}</p>".format(inline(" ".join(para))))
        if bullets:
            out.append("<ul>{}</ul>".format("".join("<li>{}</li>".format(inline(b)) for b in bullets)))
        if rows:
            out.append(md_table(rows, set()))
        para, bullets, rows = [], [], []

    # Every HTML comment goes, wherever it sits: a block, a line, or mid-sentence.
    md = re.sub(r"<!--.*?-->", "", md, flags=re.S)
    title = ""
    in_comment = False
    for raw in md.splitlines():
        line = raw.rstrip()
        if in_comment:
            in_comment = "-->" not in line
            continue
        if line.lstrip().startswith("<!--"):
            in_comment = "-->" not in line
            continue
        m = re.match(r"^(#{1,3}) (.*)$", line)
        if m:
            flush()
            level, text = len(m.group(1)), m.group(2).strip()
            if level == 1:
                title = text
                continue
            slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
            out.append('<h{0} id="{1}">{2}</h{0}>'.format(level, slug, html.escape(text)))
        elif not line.strip():
            flush()
        elif line.lstrip().startswith("|"):
            if para or bullets:
                flush()
            rows.append(line)
        elif line.startswith("- "):
            if para or rows:
                flush()
            bullets.append(line[2:].strip())
        else:
            if bullets or rows:
                flush()
            para.append(line.strip())
    flush()
    # The owner's to-confirm notes are for the drafts only: none reaches the public page.
    return title, re.sub(r"\s*\[confirm[^\]]*\]", "", "\n".join(out))


def build_stamp():
    sha = os.environ.get("GITHUB_SHA", "")
    if not sha:
        try:
            sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip()
        except Exception:
            sha = "local"
    return "{} · {}".format(datetime.date.today().isoformat(), sha[:7])


def req_link(r):
    return '<a class="req" href="https://github.com/nbacheller/wrendns/blob/main/spec/01-requirements.md">{}</a>'.format(
        html.escape(r)
    )


def render_standards(page, data):
    items = sorted(data["standards"], key=lambda s: (STATUS_ORDER[s["status"]], int(s["rfc"])))
    counts = {k: sum(1 for s in items if s["status"] == k) for k in STATUS_ORDER}
    summary = (
        '<p class="muted"><b>{supported}</b> supported · <b>{partial}</b> partial · <b>{planned}</b> planned</p>'.format(**counts)
    )
    rows, cards = [], []
    for s in items:
        rfc, title, status = s["rfc"], html.escape(s["title"]), s["status"]
        link = "https://www.rfc-editor.org/rfc/rfc{}".format(rfc)
        rows.append(
            '      <tr><td><a href="{link}">RFC {rfc}</a></td><td>{title}</td>'
            '<td><span class="pill {status}">{status}</span></td><td>{reqs}</td></tr>'.format(
                link=link, rfc=rfc, title=title, status=status, reqs=" ".join(req_link(r) for r in s["reqs"])
            )
        )
        svg = read(os.path.join(SITE, "diagrams", s["diagram"] + ".svg")).strip()
        cards.append(
            '    <article class="card" id="rfc{rfc}"><h3><a href="{link}">RFC {rfc}</a> '
            '<span class="pill {status}">{status}</span></h3><p><b>{title}.</b> {summary}</p>\n{svg}\n    </article>'.format(
                rfc=rfc, link=link, status=status, title=title, summary=html.escape(s["summary"]), svg=svg
            )
        )
    page = page.replace("<!-- @standards-summary -->", summary)
    page = page.replace("<!-- @standards-rows -->", "\n".join(rows))
    page = page.replace("<!-- @standards-cards -->", "\n".join(cards))
    return page


# REQ: DOC-002/003 (T4.6) — the configuration reference, rendered from the JSON Schema the
# binary prints (`wrendns config schema`), committed as docs/config-schema.json and kept
# current by a test in wrendns-config. Sections follow the order of a typical config.
CONFIG_ORDER = [
    "config_version", "node", "listen", "upstream", "upstream_group", "route", "list", "filter",
    "group", "client", "clients", "record", "local", "access", "ratelimit", "special", "cache",
    "telemetry", "api", "auth", "cluster",
]


def _resolve(s, defs):
    """Follows $ref / single allOf / Option (anyOf with null); returns (schema, ref name)."""
    name = None
    for _ in range(8):
        if "$ref" in s:
            name = s["$ref"].split("/")[-1]
            s = dict(defs[name], **{k: v for k, v in s.items() if k != "$ref"})
        elif "allOf" in s and len(s["allOf"]) == 1:
            s = dict(s["allOf"][0], **{k: v for k, v in s.items() if k != "allOf"})
        elif "anyOf" in s and any(x.get("type") == "null" for x in s["anyOf"]):
            rest = [x for x in s["anyOf"] if x.get("type") != "null"]
            s = dict(rest[0], **{k: v for k, v in s.items() if k != "anyOf"}) if len(rest) == 1 else s
            if len(rest) != 1:
                break
        else:
            break
    return s, name


def _enum_values(s):
    if "enum" in s:
        return [str(v) for v in s["enum"]]
    alts = s.get("oneOf") or s.get("anyOf") or []
    vals = []
    for a in alts:
        if "const" in a:
            vals.append(str(a["const"]))
        elif "enum" in a:
            vals += [str(v) for v in a["enum"]]
        else:
            return None
    return vals or None


def _type_label(s, defs):
    s, name = _resolve(s, defs)
    vals = _enum_values(s)
    if vals:
        return " | ".join('"{}"'.format(v) for v in vals)
    t = s.get("type")
    if isinstance(t, list):
        t = [x for x in t if x != "null"]
        t = t[0] if len(t) == 1 else "/".join(t)
    if t == "array":
        return "list of " + _type_label(s.get("items", {}), defs)
    if t == "object" and name:
        return name
    if t:
        return {"integer": "integer", "string": "string", "boolean": "true/false", "number": "number"}.get(t, t)
    alts = s.get("oneOf") or s.get("anyOf")
    if alts:
        kinds = sorted({a.get("type", "?") for a in alts})
        if kinds == ["integer", "string"]:
            return "size (bytes or \"32MiB\")"
        return " or ".join(kinds)
    return name or "value"


def _toml(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, str):
        return json.dumps(v)
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, list):
        return "[" + ", ".join(_toml(x) for x in v) + "]" if len(json.dumps(v)) < 60 else "[…]"
    if v is None:
        return "(none)"
    return "{…}"


def _is_table(s, defs):
    r, _ = _resolve(s, defs)
    return r.get("type") == "object" and "properties" in r


def _section(path, s, defs, array, out):
    s, _ = _resolve(s, defs)
    if s.get("type") == "array":
        s, _ = _resolve(s.get("items", {}), defs)
        array = True
    head = "[[{}]]".format(path) if array else "[{}]".format(path)
    anchor = "cfg-" + path.replace(".", "-")
    out.append('<section class="cfg" id="{}"><h3><a href="#{}"><code>{}</code></a></h3>'.format(anchor, anchor, head))
    desc = s.get("description", "")
    if desc:
        out.append("<p>{}</p>".format(_md(desc)))
    rows, nested = [], []
    for key, p in sorted(s.get("properties", {}).items()):
        r, _ = _resolve(p, defs)
        if _is_table(p, defs) or (r.get("type") == "array" and _is_table(r.get("items", {}), defs) and key not in ("rules",)):
            nested.append((key, p))
            continue
        d = p.get("default", r.get("default"))
        rows.append(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(key),
                html.escape(_type_label(p, defs)),
                "<code>{}</code>".format(html.escape(_toml(d))) if "default" in p or "default" in r else "",
                _md(p.get("description", r.get("description", ""))),
            )
        )
    if rows:
        out.append('<div class="table-wrap"><table><thead><tr><th>Key</th><th>Type</th><th>Default</th><th>Meaning</th></tr></thead><tbody>')
        out += rows
        out.append("</tbody></table></div>")
    out.append("</section>")
    for key, p in nested:
        _section(path + "." + key, p, defs, False, out)


def _md(text):
    """Backticks → <code>, the rest escaped; one paragraph."""
    parts = text.replace("\n", " ").split("`")
    return "".join("<code>{}</code>".format(html.escape(x)) if i % 2 else html.escape(x) for i, x in enumerate(parts))


def render_config(page, schema):
    defs = schema.get("$defs", {})
    props = schema["properties"]
    order = [k for k in CONFIG_ORDER if k in props] + sorted(k for k in props if k not in CONFIG_ORDER)
    out, toc = [], []
    scalars = [k for k in order if not _is_table(props[k], defs) and _resolve(props[k], defs)[0].get("type") != "array"]
    if scalars:
        out.append('<section class="cfg" id="cfg-top"><h3><a href="#cfg-top">Top level</a></h3><div class="table-wrap"><table><thead><tr><th>Key</th><th>Type</th><th>Default</th><th>Meaning</th></tr></thead><tbody>')
        for k in scalars:
            p = props[k]
            out.append("<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                k, html.escape(_type_label(p, defs)), "<code>{}</code>".format(html.escape(_toml(p["default"]))) if "default" in p else "", _md(p.get("description", ""))))
        out.append("</tbody></table></div></section>")
    for k in order:
        if k in scalars:
            continue
        array = _resolve(props[k], defs)[0].get("type") == "array"
        toc.append('<a href="#cfg-{}"><code>{}</code></a>'.format(k, ("[[{}]]" if array else "[{}]").format(k)))
        _section(k, props[k], defs, array, out)
    page = page.replace("<!-- @config-toc -->", " · ".join(toc))
    return page.replace("<!-- @config-reference -->", "\n".join(out))


# REQ: DOC-006, OPS-003 — every Helm chart value with its default and meaning, read from the
# chart's own values.yaml (its comments are the documentation), so the page can't drift.
HELM_VALUES = os.path.join(ROOT, "deploy", "helm", "wrendns", "values.yaml")
HELM_SCHEMA = os.path.join(ROOT, "deploy", "helm", "wrendns", "values.schema.json")
_KEY = re.compile(r'^( *)([A-Za-z0-9_.-]+|"[^"]+"):(?: +(.*))?$')
_REQ = re.compile(r"^REQ: [^—]+— ")


def _desc(lines):
    text = " ".join(x.strip() for x in lines).strip()
    text = _REQ.sub("", text)
    return text[:1].upper() + text[1:]


def parse_values(text):
    """values.yaml → [[path, default or None, description, example]], standard library only.

    Covers what the chart uses: nested maps, scalars, flow lists and maps, and `|` blocks. A
    comment block directly above a key describes it; one directly below a key and followed by
    a blank line is that key's example (commented-out YAML)."""
    lines = text.split("\n")
    rows, stack, pending, last = [], [], [], None
    i = 0
    while i < len(lines):
        raw = lines[i]
        s = raw.strip()
        if not s:
            if pending and last is not None and pending[0] == "after":
                rows[last][3] = "\n".join(pending[1:])
            pending, last = [], None
            i += 1
            continue
        if s.startswith("#"):
            if not pending:
                pending = ["after" if last is not None else "before"]
            pending.append(s[1:])
            i += 1
            continue
        m = _KEY.match(raw)
        if not m:
            i += 1
            continue
        ind, key, val = len(m.group(1)), m.group(2).strip('"'), (m.group(3) or "").strip()
        while stack and stack[-1][0] >= ind:
            stack.pop()
        path = ".".join([k for _, k in stack] + [key])
        desc = _desc(pending[1:]) if pending else ""
        pending = []
        if val.startswith("|"):
            block, i = [], i + 1
            while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > ind):
                block.append(lines[i])
                i += 1
            while block and not block[-1].strip():
                block.pop()
            cut = min((len(b) - len(b.lstrip()) for b in block if b.strip()), default=0)
            rows.append([path, "\n".join(b[cut:] for b in block), desc, ""])
            last = len(rows) - 1
            continue
        if val:
            rows.append([path, val, desc, ""])
        else:
            stack.append((ind, key))
            rows.append([path, None, desc, ""])
        last = len(rows) - 1
        i += 1
    return rows


def helm_values_errors(rows):
    """Every key the chart's schema knows must be in values.yaml (and so on the page)."""
    schema = json.loads(read(HELM_SCHEMA))
    paths = {r[0] for r in rows}
    errs = []

    def walk(prefix, s):
        for k, p in s.get("properties", {}).items():
            path = prefix + k
            if path not in paths:
                errs.append("helm-values: {} is in values.schema.json but not in values.yaml".format(path))
            walk(path + ".", p)

    walk("", schema)
    return errs


def render_helm_values(page, rows):
    def cell(v):
        if v is None:
            return ""
        if "\n" in v:
            return "<pre><code>{}</code></pre>".format(html.escape(v))
        return "<code>{}</code>".format(html.escape(v))

    def row(r, rel):
        ex = '<pre class="ex"><code>{}</code></pre>'.format(html.escape(r[3])) if r[3] else ""
        return '<tr id="v-{}"><td><code>{}</code></td><td>{}</td><td>{}{}</td></tr>'.format(
            r[0].replace(".", "-"), html.escape(rel), cell(r[1]), _md(r[2]), ex)

    head = '<div class="table-wrap"><table><thead><tr><th>Key</th><th>Default</th><th>Meaning</th></tr></thead><tbody>'
    tops = [r for r in rows if "." not in r[0]]
    out, toc = [], []
    out.append('<section class="cfg helm" id="v-top"><h3><a href="#v-top">Top level</a></h3>' + head)
    out += [row(r, r[0]) for r in tops if r[1] is not None]
    out.append("</tbody></table></div></section>")
    for t in tops:
        if t[1] is not None:
            continue
        toc.append('<a href="#v-{0}"><code>{0}</code></a>'.format(t[0]))
        out.append('<section class="cfg helm" id="v-{0}"><h3><a href="#v-{0}"><code>{0}</code></a></h3>'.format(t[0]))
        if t[2]:
            out.append("<p>{}</p>".format(_md(t[2])))
        inner = [r for r in rows if r[0].startswith(t[0] + ".") and (r[1] is not None or r[2])]
        if inner:
            out.append(head)
            out += [row(r, r[0][len(t[0]) + 1:]) for r in inner]
            out.append("</tbody></table></div>")
        out.append("</section>")
    page = page.replace("<!-- @values-toc -->", " · ".join(toc))
    return page.replace("<!-- @values-reference -->", "\n".join(out))


# REQ: DOC-002/003 (T4.7) — the performance page shows the newest bench-full result in
# site/data/bench/ (harness numbers only) and publishes every result file next to it.
BENCH_DIR = os.path.join(SITE, "data", "bench")


def _us(v):
    return "{:.0f} µs".format(v) if v < 1000 else "{:.1f} ms".format(v / 1000)


def render_transports(name):
    """T9.13 — the newest `bench/run.sh transports` result: cache hits per transport."""
    d = json.loads(read(os.path.join(BENCH_DIR, name)))
    host, s = d["host"], d["summary"]
    out = ['<div class="card bench">', "<h3>By transport</h3>"]
    out.append(
        "<p><b>{cpu}</b> ({cores} threads, {arch}) · {date} · "
        '<a href="data/bench/{name}">raw results (JSON)</a></p>'.format(
            cpu=html.escape(host["cpu"]), cores=host["cores"], arch=host["arch"],
            date=d["started"][:10], name=name,
        )
    )
    out.append('<div class="table-wrap"><table><thead><tr><th>Transport</th><th class="num">Peak qps</th>'
               '<th class="num">p50 at 50%</th><th class="num">p99 at 50%</th><th class="num">Loss</th></tr></thead><tbody>')
    labels = {"cache-hot": "UDP", "cache-hot/tcp": "TCP", "cache-hot/dot": "DoT", "cache-hot/doh": "DoH (HTTP/2)"}
    for key, label in labels.items():
        c = s.get(key)
        if not c:
            continue
        at = (c.get("at_load") or {}).get("50", {})
        lat = at.get("latency_us", c["latency_us"])
        out.append(
            '<tr><td>{l}</td><td class="num">{q:,.0f}</td><td class="num">{p50}</td><td class="num">{p99}</td>'
            '<td class="num">{loss:.2f}%</td></tr>'.format(l=label, q=c["qps"], p50=_us(lat["p50"]), p99=_us(lat["p99"]),
                                                          loss=c["loss_pct"])
        )
    out.append("</tbody></table></div>")
    out.append('<p class="muted">The same cache-hit corpus over each transport, from one node with a throwaway '
               "certificate. UDP, TCP, and DoT from dnsperf; DoH from h2load (RFC 8484 GET). The load generator "
               "runs on the same machine, so compare the rows with each other rather than with other hosts.</p>")
    out.append("</div>")
    return out


def render_bench(page):
    files = sorted(f for f in os.listdir(BENCH_DIR) if f.endswith(".json"))
    full = [f for f in files if f.endswith("-full.json")]
    if not full:
        sys.exit("site/data/bench has no bench-full results")
    name = full[-1]
    d = json.loads(read(os.path.join(BENCH_DIR, name)))
    host, srv, s = d["host"], d["server"], d["summary"]
    raw = "data/bench/" + name
    rev = d["git"]["rev"][:7]
    out = ['<div class="card bench">']
    out.append(
        "<p><b>{cpu}</b> ({cores} threads, {arch}, Linux {kernel}) · {workers} DNS workers · {date} · "
        'commit <a href="https://github.com/nbacheller/wrendns/commit/{full}">{rev}</a> · '
        '<a href="{raw}">raw results (JSON)</a></p>'.format(
            cpu=html.escape(host["cpu"]), cores=host["cores"], arch=host["arch"],
            kernel=html.escape(host["kernel"].split("-")[0]), workers=srv["workers"],
            date=d["started"][:10], full=d["git"]["rev"], rev=rev, raw=raw,
        )
    )
    out.append('<div class="table-wrap"><table><thead><tr><th>Corpus</th><th class="num">Peak qps</th>'
               '<th>Load</th><th class="num">Offered qps</th><th class="num">p50</th><th class="num">p99</th>'
               '<th class="num">Loss</th></tr></thead><tbody>')
    for corpus in ("cache-hot", "blocked", "miss-heavy"):
        c = s.get(corpus)
        if not c:
            continue
        loads = c.get("at_load") or {}
        rows = [(pct, l["offered_qps"], l["latency_us"], l["loss_pct"]) for pct, l in sorted(loads.items(), key=lambda x: int(x[0]))]
        if not rows:
            rows = [("fixed", c["qps"], c["latency_us"], c["loss_pct"])]
        for i, (pct, qps, lat, loss) in enumerate(rows):
            out.append(
                "<tr>{head}<td>{load}</td><td class=\"num\">{qps:,.0f}</td><td class=\"num\">{p50}</td>"
                "<td class=\"num\">{p99}</td><td class=\"num\">{loss:.2f}%</td></tr>".format(
                    head='<td rowspan="{n}"><code>{c}</code></td><td class="num" rowspan="{n}">{peak}</td>'.format(
                        n=len(rows), c=corpus, peak="{:,.0f}".format(c["qps"]) if loads else "—")
                    if i == 0 else "",
                    load=(pct + "%") if pct != "fixed" else "fixed rate", qps=qps,
                    p50=_us(lat["p50"]), p99=_us(lat["p99"]), loss=loss,
                )
            )
    out.append("</tbody></table></div>")
    out.append(
        "<p class=\"muted\">Server: ready in {ready:.0f} ms, filter ready in {filt:.1f} s, {idle:.0f} MiB idle and {peak:.0f} MiB peak RSS "
        "with {n} blocklists loaded. {runs} runs of {dur} s per corpus; each number is the median across runs. "
        "Load generator: dnsperf {tool}, {threads} threads, {clients} clients.</p>".format(
            ready=srv["ready_ms"], filt=srv.get("filter_ready_s", 0), idle=srv["idle_rss_kib"] / 1024,
            peak=srv["peak_rss_kib"] / 1024, n=len(srv.get("lists", [])), runs=d["params"]["runs"],
            dur=d["params"]["duration_s"], tool=html.escape(d["tools"]["dnsperf"]),
            threads=d["params"]["threads"], clients=d["params"]["clients"],
        )
    )
    out.append("</div>")
    transports = [f for f in files if f.endswith("-transports.json")]
    if transports:
        out += render_transports(transports[-1])
    return page.replace("<!-- @bench -->", "\n".join(out)), files


# REQ: DOC-006 — the decisions explorer: every ADR in spec/11-decisions.md, parsed and rendered
# here (a small Markdown subset: paragraphs, nested lists, tables, inline code, bold, italics),
# with its status, the requirements it cites, and the ADRs it mentions and that mention it.
AREAS = {
    "DNS": "DNS core", "UPS": "Upstreams", "FLT": "Filtering", "OBS": "Observability",
    "CLU": "Clustering and HA", "API": "API and UI", "AGT": "Agents", "OPS": "Deployment and operations",
    "DOC": "Site and docs", "NFR": "Performance and footprint",
}
STATUS_TEXT = {
    "accepted": "Agreed with the project owner.",
    "proposed": "Chosen during implementation where the specification left a gap. It is in effect, "
                "and waits for the owner's review.",
}


def md_inline(s, known):
    s = html.escape(s, quote=False)
    codes = []

    def code(m):
        codes.append(m.group(1))
        return "\x00{}\x00".format(len(codes) - 1)

    s = re.sub(r"`([^`]+)`", code, s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"(?<![\w*])\*(?![\s*])(.+?)(?<![\s*])\*(?![\w*])", r"<i>\1</i>", s)
    s = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r'<a href="\2">\1</a>', s)
    # The record's own part page, so the link works from every part (a bare #adr-NNN only works on its own part).
    s = re.sub(r"\bADR-(\d{3,4})\b",
               lambda m: '<a href="{1}">ADR-{0}</a>'.format(m.group(1), adr_href("ADR-" + m.group(1)))
               if "ADR-" + m.group(1) in known else m.group(0), s)
    return re.sub("\x00(\\d+)\x00", lambda m: "<code>{}</code>".format(codes[int(m.group(1))]), s)


LIST_RE = re.compile(r"^(\s*)(?:- |(\d+)\. )(.*)$")


def md_list(lines, known):
    out, stack = [], []
    for line in lines:
        m = LIST_RE.match(line)
        if not m:
            out.append(" " + md_inline(line.strip(), known))
            continue
        ind, tag = len(m.group(1)), "ol" if m.group(2) else "ul"
        while stack and ind < stack[-1][0]:
            out.append("</li></{}>".format(stack.pop()[1]))
        if not stack or ind > stack[-1][0]:
            out.append("<{}>".format(tag))
            stack.append((ind, tag))
        else:
            out.append("</li>")
        out.append("<li>" + md_inline(m.group(3), known))
    while stack:
        out.append("</li></{}>".format(stack.pop()[1]))
    return "".join(out)


def md_table(lines, known):
    rows = [[c.strip() for c in l.strip().strip("|").split("|")] for l in lines]
    rows = [r for r in rows if not all(re.fullmatch(r":?-{2,}:?", c) for c in r)]
    if not rows:
        return ""
    head = "".join("<th>{}</th>".format(md_inline(c, known)) for c in rows[0])
    body = "".join("<tr>{}</tr>".format("".join("<td>{}</td>".format(md_inline(c, known)) for c in r)) for r in rows[1:])
    return '<div class="table-wrap"><table><thead><tr>{}</tr></thead><tbody>{}</tbody></table></div>'.format(head, body)


def md_blocks(lines, known):
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
        elif line.lstrip().startswith("|"):
            j = i
            while j < len(lines) and lines[j].lstrip().startswith("|"):
                j += 1
            out.append(md_table(lines[i:j], known))
            i = j
        elif LIST_RE.match(line):
            j = i + 1
            while j < len(lines) and (LIST_RE.match(lines[j]) or (lines[j].startswith("  ") and lines[j].strip())):
                j += 1
            out.append(md_list(lines[i:j], known))
            i = j
        else:
            j = i
            while j < len(lines) and lines[j].strip() and not LIST_RE.match(lines[j]) and not lines[j].lstrip().startswith("|"):
                j += 1
            out.append("<p>{}</p>".format(md_inline(" ".join(l.strip() for l in lines[i:j]), known)))
            i = j
    return "\n".join(out)


ADR_HEAD = re.compile(r"^## (ADR-(\d{3,4})) — (.*?)(?: \(([^()]*)\))?\s*$")
SECTION = re.compile(r"^\*\*([A-Z][A-Za-z ]+):\*\*\s*(.*)$")


# REQ: DOC-005, DOC-006 (ADR-136) — the records live on part pages of this many each, so no
# page outgrows the page budget as decisions are added; decisions.html is their index. Ten
# since 2026-11-29: the records of the 1100s are long, and fifty of them passed 500 KiB.
ADRS_PER_PAGE = 10


def adr_page(num):
    """The part page that holds ADR number `num`."""
    return "decisions-{}.html".format((num - 1) // ADRS_PER_PAGE + 1)


def adr_href(adr_id):
    """A link to one decision record (`ADR-061`) on its part page."""
    return "{}#{}".format(adr_page(int(adr_id[4:])), adr_id.lower())


def parse_adrs():
    adrs, cur = [], None
    for line in read(os.path.join(ROOT, "spec", "11-decisions.md")).splitlines():
        m = ADR_HEAD.match(line)
        if m:
            cur = {"id": m.group(1), "num": int(m.group(2)), "title": m.group(3).strip(),
                   "status": (m.group(4) or "Proposed").strip(), "heading": line[3:].strip(), "lines": []}
            adrs.append(cur)
        elif line.startswith("## ADR-"):
            sys.exit("spec/11-decisions.md: a record heading is not '## ADR-NNN — Title (Status)': " + line[:40])
        elif line.startswith("## ") or line.startswith("# "):
            cur = None
        elif cur is not None:
            cur["lines"].append(line)
    return adrs


# REQ: DOC-006 — the decision records are published. False takes them off the public site (the index
# then shows DECISIONS_PAUSED) while they are being edited.
PUBLISH_DECISIONS = True
DECISIONS_PAUSED = ('<p class="legend">The decision records are being edited and will be back soon. '
                    'The design is described in the guides and on the For nerds page.</p>')


def render_decisions(page, reqs):
    """The index page (decisions.html) and the part pages, as `{name: html}`."""
    adrs = parse_adrs()
    known = {a["id"] for a in adrs}
    ids = [a["id"] for a in adrs]
    if len(ids) != len(known):
        sys.exit("spec/11-decisions.md: an ADR number is used twice")
    for a in adrs:
        body = "\n".join(a["lines"])
        a["mentions"] = sorted({x for x in re.findall(r"\bADR-\d{3,4}\b", body) if x in known and x != a["id"]})
        a["reqs"] = sorted({x for x in re.findall(r"\b[A-Z]{3}-\d{3}\b", body) if x in reqs})
        a["areas"] = sorted({r[:3] for r in a["reqs"] if r[:3] in AREAS})
    mentioned_by = {a["id"]: [] for a in adrs}
    for a in adrs:
        for x in a["mentions"]:
            mentioned_by[x].append(a["id"])
    counts = {}
    for a in adrs:
        counts[a["status"]] = counts.get(a["status"], 0) + 1
    legend = " ".join(
        '<span><span class="pill {c}">{s}</span> {n} · {t}</span>'.format(
            c=html.escape(s.lower()), s=html.escape(s), n=n, t=html.escape(STATUS_TEXT.get(s.lower(), "")))
        for s, n in sorted(counts.items(), key=lambda kv: -kv[1]))
    summary = '<p class="legend adr-legend">{} decisions. {}</p>'.format(len(adrs), legend)
    num_of = {a["id"]: a["num"] for a in adrs}
    parts = sorted({adr_page(a["num"]) for a in adrs}, key=lambda n: int(n[10:-5]))
    records = {n: [] for n in parts}
    index = []
    for a in sorted(adrs, key=lambda a: a["num"]):
        mine = adr_page(a["num"])

        def here(x, mine=mine):
            # Same part page: an anchor; another one: that page.
            return "#" + x.lower() if adr_page(num_of[x]) == mine else adr_href(x)

        sections, cur = [], None
        for line in a["lines"]:
            m = SECTION.match(line)
            if m:
                cur = [m.group(1), [m.group(2)] if m.group(2) else []]
                sections.append(cur)
            elif cur is None:
                if line.strip():
                    cur = ["Notes", [line]]
                    sections.append(cur)
            else:
                cur[1].append(line)
        gist = ""
        for label, lines in sections:
            if label == "Context" and lines:
                first = re.split(r"(?<=[.!?])\s", " ".join(l.strip() for l in lines if l.strip() and not LIST_RE.match(l)), 1)[0]
                gist = re.sub(r"<[^>]+>", "", md_inline(first, set()))
                break
        body = "".join('<h3>{}</h3>{}'.format(html.escape(label), md_blocks(lines, known)) for label, lines in sections)
        chips = []
        if a["reqs"]:
            chips.append('<p class="chips"><span class="muted small">Requirements</span> ' + " ".join(
                '<span class="chip req" title="{}">{}</span>'.format(html.escape(reqs[r][0]), r) for r in a["reqs"]) + "</p>")
        if a["mentions"]:
            chips.append('<p class="chips"><span class="muted small">Builds on</span> ' + " ".join(
                '<a class="chip adr" href="{}">{}</a>'.format(here(x), x) for x in a["mentions"]) + "</p>")
        if mentioned_by[a["id"]]:
            chips.append('<p class="chips"><span class="muted small">Referenced by</span> ' + " ".join(
                '<a class="chip adr" href="{}">{}</a>'.format(here(x), x) for x in sorted(mentioned_by[a["id"]])) + "</p>")
        areas = "".join('<span class="chip area" data-area="{a}" title="{t}">{a}</span>'.format(a=x, t=html.escape(AREAS[x])) for x in a["areas"])
        gist_html = '<span class="adr-gist muted">{}</span>'.format(html.escape(gist)) if gist else ""
        # The index: one line per record, linking to its part page (the id is kept here too, so
        # an old decisions.html#adr-NNN link still lands on it without JavaScript).
        index.append(
            '<article class="adr adr-row card" id="{lid}" data-num="{num}" data-status="{st}" data-areas="{areas_attr}">'
            '<a class="adr-head" href="{href}"><span class="adr-id">{id}</span> <span class="adr-title">{title}</span></a>'
            '<span class="adr-meta"><span class="pill {st}">{status}</span>{areas}</span>{gist}</article>'.format(
                lid=a["id"].lower(), num=a["num"], st=html.escape(a["status"].lower()), areas_attr=" ".join(a["areas"]),
                href=adr_href(a["id"]), id=a["id"], title=md_inline(a["title"], set()), status=html.escape(a["status"]),
                areas=areas, gist=gist_html,
            )
        )
        records[mine].append(
            '<details class="adr card" id="{lid}" data-num="{num}" data-status="{st}" data-areas="{areas_attr}">'
            '<summary><span class="adr-head"><span class="adr-id">{id}</span> <span class="adr-title">{title}</span></span>'
            '<span class="adr-meta"><span class="pill {st}">{status}</span>{areas}</span>'
            '{gist}</summary>'
            '<div class="adr-body">{body}{chips}'
            '<p class="small adr-links"><a href="#{lid}">Link to this decision</a> · '
            '<a href="{gh}spec/11-decisions.md#{anchor}">In the specification</a></p></div></details>'.format(
                lid=a["id"].lower(), num=a["num"], st=html.escape(a["status"].lower()), areas_attr=" ".join(a["areas"]),
                id=a["id"], title=md_inline(a["title"], set()), status=html.escape(a["status"]), areas=areas,
                gist=gist_html,
                body=body, chips="".join(chips), gh=GH, anchor=gh_anchor(a["heading"]),
            )
        )
    def nav(current):
        links = ['<a href="decisions.html"{}>All decisions</a>'.format(' aria-current="page"' if current is None else "")]
        for n in parts:
            nums = [a["num"] for a in adrs if adr_page(a["num"]) == n]
            label = "ADR-{:03d} to {:03d}".format(min(nums), max(nums))
            links.append('<a href="{}"{}>{}</a>'.format(n, ' aria-current="page"' if n == current else "", label))
        return '<nav class="adr-parts" aria-label="Decision pages">{}</nav>'.format(" ".join(links))

    pages = {"decisions.html": page.replace("<!-- @decisions-summary -->", summary + nav(None)).replace(
        "<!-- @decisions -->", "\n".join(index))}
    for n in parts:
        nums = [a["num"] for a in adrs if adr_page(a["num"]) == n]
        span = "ADR-{:03d} to ADR-{:03d}".format(min(nums), max(nums))
        part = page.replace("<title>Decisions — WrenDNS</title>", "<title>Decisions {} — WrenDNS</title>".format(span))
        part = part.replace("<h1>Decisions</h1>", "<h1>Decisions <span class=\"muted\">{}</span></h1>".format(span))
        pages[n] = part.replace("<!-- @decisions-summary -->", nav(n)).replace("<!-- @decisions -->", "\n".join(records[n]))
    return pages


# REQ: API-011, DOC-006 (T3.11) — the glossary page, from the same file as the UI's "?" panels.
FLOW_TEXT = {
    "cache": "answered from memory",
    "local": "answered with your own names",
    "blocked": "blocked",
    "route": "sent to the server you chose for that domain",
    "upstream": "sent to a public DNS server",
    "refused": "refused",
}


def render_glossary(page):
    data = json.loads(read(os.path.join(ROOT, "docs", "help", "topics.json")))
    out = []
    for t in sorted(data["topics"], key=lambda t: t["title"].lower()):
        docs = (
            ' <a href="https://github.com/nbacheller/wrendns/blob/main/docs/{}{}">Docs</a>'.format("" if "#" in t["docs"] else "running.md#", t["docs"])
            if t.get("docs") else ""
        )
        path = ' <span class="pill supported">{}</span>'.format(FLOW_TEXT[t["diagram"]]) if t.get("diagram") else ""
        # REQ: OBS-010 (T27.1) — a topic's list (the alert conditions), one line each.
        items = "<ul>{}</ul>".format("".join(
            "<li><code>{}</code>: {}</li>".format(html.escape(i["name"]), html.escape(i["line"])) for i in t["items"]
        )) if t.get("items") else ""
        out.append(
            '<article class="card term" id="{id}"><h3><a href="#{id}">{title}</a>{path}</h3>'
            '<p class="muted small">{term}</p><p>{summary}</p>'
            "<p><b>When:</b> {when}</p><p><b>Example:</b> {example}</p><p><b>Careful:</b> {caution}{docs}</p>{items}</article>".format(
                id=html.escape(t["id"]), title=html.escape(t["title"]), term=html.escape(t["term"]),
                summary=html.escape(t["summary"]), when=html.escape(t["when"]), example=html.escape(t["example"]),
                caution=html.escape(t["caution"]), docs=docs, path=path, items=items,
            )
        )
    return page.replace("<!-- @glossary -->", "\n".join(out))


# REQ: DOC-004, DOC-006 (T6.10) — the "For nerds" page: an interactive architecture view built
# from site/data/architecture.json and checked against the repo, so it can't drift. Arrows,
# "used by", line counts and dependency users come from the code, not from the JSON.
GH = "https://github.com/nbacheller/wrendns/blob/main/"
GH_TREE = "https://github.com/nbacheller/wrendns/tree/main/"


def cargo_deps(path):
    """Normal dependency names in one Cargo.toml (not dev- or build-dependencies)."""
    deps, on = set(), False
    for line in read(path).splitlines():
        s = line.strip()
        if s.startswith("["):
            h = s.strip("[]").strip()
            on = h == "dependencies" or (h.startswith("target.") and h.endswith(".dependencies")) or h == "workspace.dependencies"
            continue
        m = re.match(r"^([A-Za-z0-9_-]+)\s*(=|\.)", s)
        if on and m:
            deps.add(m.group(1))
    return deps


def gh_anchor(heading):
    """GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens."""
    return re.sub(r"[^a-z0-9 _-]", "", heading.lower()).replace(" ", "-")


def repo_ids():
    adrs = {}
    for line in read(os.path.join(ROOT, "spec", "11-decisions.md")).splitlines():
        m = re.match(r"^## (ADR-\d{3,4})\b(.*)$", line)
        if m:
            adrs[m.group(1)] = (line[3:].strip(), gh_anchor(line[3:].strip()))
    # Requirement rows: spec/01, plus the agent requirements (AGT) defined in spec/13 §2.
    reqs = {}
    for spec in ("01-requirements.md", "13-agent-api-and-mcp.md"):
        for line in read(os.path.join(ROOT, "spec", spec)).splitlines():
            m = re.match(r"\|\s*([A-Z]{3}-\d{3})\s*\|\s*(P\d)\s*\|\s*(.*?)\s*\|\s*$", line)
            if m:
                reqs[m.group(1)] = (m.group(3), spec)
    return adrs, reqs


def rust_stats(src):
    files, lines = 0, 0
    for d, _, names in os.walk(src):
        for n in names:
            if n.endswith(".rs"):
                files += 1
                with open(os.path.join(d, n), encoding="utf-8") as f:
                    lines += sum(1 for _ in f)
    return files, lines


def public_types(src):
    names = set()
    for d, _, files in os.walk(src):
        for n in files:
            if n.endswith(".rs"):
                names |= set(re.findall(r"pub(?:\([a-z]+\))?\s+(?:struct|enum|trait|type)\s+([A-Z][A-Za-z0-9_]*)", read(os.path.join(d, n))))
    return names


def nerds_errors(arch, adrs, reqs):
    errors = []
    dirs = {d for d in os.listdir(os.path.join(ROOT, "crates")) if os.path.isfile(os.path.join(ROOT, "crates", d, "Cargo.toml"))}
    listed = set(arch["crates"])
    errors += ["architecture.json: crate {} is in crates/ but not described".format(c) for c in sorted(dirs - listed)]
    errors += ["architecture.json: crate {} is described but not in crates/".format(c) for c in sorted(listed - dirs)]
    layers = {l["id"] for l in arch["layers"]}
    all_deps = cargo_deps(os.path.join(ROOT, "Cargo.toml"))
    for c in dirs:
        all_deps |= cargo_deps(os.path.join(ROOT, "crates", c, "Cargo.toml"))

    def ids(where, item):
        for a in item.get("adrs", []):
            if a not in adrs:
                errors.append("architecture.json: {} cites {}, which spec/11 doesn't have".format(where, a))
        for r in item.get("reqs", []):
            if r not in reqs:
                errors.append("architecture.json: {} cites {}, which spec/01 doesn't have".format(where, r))
        code = item.get("code")
        if code and not os.path.exists(os.path.join(ROOT, code)):
            errors.append("architecture.json: {} points at {}, which doesn't exist".format(where, code))

    for name, c in arch["crates"].items():
        ids(name, c)
        if c["layer"] not in layers:
            errors.append("architecture.json: {} has unknown layer {}".format(name, c["layer"]))
        if name in dirs and c.get("types"):
            have = public_types(os.path.join(ROOT, "crates", name, "src"))
            errors += ["architecture.json: {} lists type {}, which the crate doesn't define".format(name, t) for t in c["types"] if t not in have]
    for p in arch["pipeline"]:
        ids("pipeline " + p["id"], p)
        if p["crate"] not in arch["crates"]:
            errors.append("architecture.json: pipeline {} names unknown crate {}".format(p["id"], p["crate"]))
    for sec in ("cluster", "agents", "formats"):
        for item in arch[sec]:
            ids("{} {}".format(sec, item.get("title") or item.get("name")), item)
    for g in arch["stack"]:
        for it in g["items"]:
            if it.get("crate") and it["crate"] not in all_deps:
                errors.append("architecture.json: stack entry {} names crate {}, which no Cargo.toml depends on".format(it["name"], it["crate"]))
    return errors


def _chips(item, adrs, reqs):
    out = []
    for a in item.get("adrs", []):
        title, anchor = adrs.get(a, (a, ""))
        out.append('<a class="chip adr" href="{}" title="{}">{}</a>'.format(adr_href(a), html.escape(title), a))
    for r in item.get("reqs", []):
        text, spec = reqs.get(r, ("", "01-requirements.md"))
        title = re.sub(r"\*\*|`", "", text)
        out.append('<a class="chip req" href="{}spec/{}" title="{}">{}</a>'.format(GH, spec, html.escape(title[:240]), r))
    return '<p class="chips">{}</p>'.format(" ".join(out)) if out else ""


def render_nerds(page, arch, adrs, reqs):
    crates = arch["crates"]
    ws = {}
    for name in crates:
        deps = cargo_deps(os.path.join(ROOT, "crates", name, "Cargo.toml"))
        ws[name] = sorted(d for d in deps if d in crates and d != name)
    users = {n: sorted(m for m in crates if n in ws[m]) for n in crates}

    # The diagram: one row per layer, crates spread evenly; arrows from a crate to what it uses.
    W, top, row_h, box_h = 1000, 10, 124, 66
    pos, labels, y = {}, [], top
    for layer in arch["layers"]:
        names = [n for n, c in crates.items() if c["layer"] == layer["id"]]
        if not names:
            continue
        labels.append('<text x="20" y="{}" class="arch-layer">{}</text>'.format(y + 12, html.escape(layer["title"])))
        n = len(names)
        bw = min(170.0, (W - 40 - (n - 1) * 14) / n) if layer["id"] != "bin" else W - 40
        total = n * bw + (n - 1) * 14
        x0 = (W - total) / 2
        for i, name in enumerate(names):
            pos[name] = (x0 + i * (bw + 14), y + 22, bw)
        y += row_h
    height = y - row_h + 22 + box_h + 16
    edges = []
    for a in crates:
        if a == "wrendns":
            continue  # the binary uses nearly everything; listed in its panel instead
        for b in ws[a]:
            ax, ay, aw = pos[a]
            bx, by, bw = pos[b]
            x1, x2 = ax + aw / 2, bx + bw / 2
            if abs(ay - by) < 1:  # same row: an arc above
                y1 = ay
                d = "M{:.0f} {:.0f} C{:.0f} {:.0f} {:.0f} {:.0f} {:.0f} {:.0f}".format(x1, y1, x1, y1 - 34, x2, y1 - 34, x2, y1)
            elif ay > by:  # uses something above
                y1, y2 = ay, by + box_h
                d = "M{:.0f} {:.0f} C{:.0f} {:.0f} {:.0f} {:.0f} {:.0f} {:.0f}".format(x1, y1, x1, y1 - 40, x2, y2 + 40, x2, y2)
            else:
                y1, y2 = ay + box_h, by
                d = "M{:.0f} {:.0f} C{:.0f} {:.0f} {:.0f} {:.0f} {:.0f} {:.0f}".format(x1, y1, x1, y1 + 40, x2, y2 - 40, x2, y2)
            edges.append('<path class="arch-edge" data-from="{}" data-to="{}" d="{}" marker-end="url(#arch-arrow)"/>'.format(a, b, d))
    nodes = []
    for name, (x, yy, bw) in pos.items():
        c = crates[name]
        files, lines = rust_stats(os.path.join(ROOT, "crates", name, "src"))
        short = name.replace("wrendns-", "") if name != "wrendns" else "wrendns (binary)"
        nodes.append(
            '<a class="arch-node layer-{layer}" href="#crate-{n}" data-crate="{n}">'
            '<rect x="{x:.0f}" y="{y}" width="{w:.0f}" height="{h}" rx="12"/>'
            # The trailing space keeps "net 2,391 lines" readable as one accessible text.
            '<text x="{cx:.0f}" y="{ty}" text-anchor="middle" class="arch-name">{short} </text>'
            '<text x="{cx:.0f}" y="{ty2}" text-anchor="middle" class="arch-meta">{lines:,} lines</text></a>'.format(
                layer=c["layer"], n=name, sum=html.escape(c["summary"]), x=x, y=yy, w=bw, h=box_h, cx=x + bw / 2,
                ty=yy + 29, ty2=yy + 51, short=html.escape(short), lines=lines,
            )
        )
    svg = (
        '<svg class="arch" viewBox="0 0 {W} {H:.0f}" role="group" aria-label="Crates and how they depend on each other">'
        '<defs><marker id="arch-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M0 0 L10 5 L0 10 z" class="arch-arrowhead"/></marker></defs>'
        "{edges}{labels}{nodes}</svg>"
    ).format(W=W, H=height, labels="".join(labels), edges="".join(edges), nodes="".join(nodes))

    def link(n):
        return '<a href="#crate-{0}"><code>{0}</code></a>'.format(n)

    details = []
    for name, c in crates.items():
        files, lines = rust_stats(os.path.join(ROOT, "crates", name, "src"))
        layer = next(l["title"] for l in arch["layers"] if l["id"] == c["layer"])
        ext = sorted(d for d in cargo_deps(os.path.join(ROOT, "crates", name, "Cargo.toml")) if d not in crates)
        rows = []
        if c.get("types"):
            rows.append("<dt>Main types</dt><dd>{}</dd>".format(" ".join("<code>{}</code>".format(html.escape(t)) for t in c["types"])))
        if c.get("budget"):
            rows.append("<dt>Budget</dt><dd>{}</dd>".format(html.escape(c["budget"])))
        rows.append("<dt>Uses</dt><dd>{}</dd>".format(", ".join(link(d) for d in ws[name]) or "no other WrenDNS crate"))
        rows.append("<dt>Used by</dt><dd>{}</dd>".format(", ".join(link(d) for d in users[name]) or "nothing (it's the top)"))
        rows.append("<dt>Libraries</dt><dd>{}</dd>".format(", ".join("<code>{}</code>".format(html.escape(d)) for d in ext) or "none"))
        rows.append('<dt>Code</dt><dd><a href="{}{}">{}</a>: {:,} lines of Rust in {} files</dd>'.format(GH_TREE, c["code"], html.escape(c["code"]), lines, files))
        details.append(
            '<article class="card arch-detail" id="crate-{n}"><h3><code>{n}</code> <span class="pill layer">{layer}</span></h3>'
            "<p><b>{sum}</b></p><p>{detail}</p><dl>{rows}</dl>{chips}</article>".format(
                n=name, layer=html.escape(layer), sum=html.escape(c["summary"]), detail=html.escape(c["detail"]),
                rows="".join(rows), chips=_chips(c, adrs, reqs),
            )
        )

    pipe = []
    for i, p in enumerate(arch["pipeline"], 1):
        pipe.append(
            '<li><details><summary><span class="step-n">{i}</span> {title} <span class="muted small">{crate}</span></summary>'
            "<p>{sum}</p>{chips}</details></li>".format(
                i=i, title=html.escape(p["title"]), crate=html.escape(p["crate"]), sum=html.escape(p["summary"]), chips=_chips(p, adrs, reqs)
            )
        )

    def cards(items, key="title"):
        out = []
        for it in items:
            # A directory is a /tree/ link on GitHub; /blob/ is for files only.
            base = GH_TREE if it.get("code") and os.path.isdir(os.path.join(ROOT, it["code"])) else GH
            code = ' <a class="small" href="{}{}">code</a>'.format(base, it["code"]) if it.get("code") else ""
            out.append('<article class="card"><h3>{}</h3><p>{}{}</p>{}</article>'.format(
                html.escape(it[key]), html.escape(it["summary"]), code, _chips(it, adrs, reqs)))
        return "\n".join(out)

    # The tech stack as one card per area: each library with why it's there, and (for Rust
    # crates) small chips naming the WrenDNS crates that use it, from Cargo.toml.
    stack = []
    for g in arch["stack"]:
        items = []
        for it in g["items"]:
            where = ""
            if it.get("crate"):
                used = sorted(n for n in crates if it["crate"] in cargo_deps(os.path.join(ROOT, "crates", n, "Cargo.toml")))
                where = '<p class="used">used in {}</p>'.format(" ".join(
                    '<a class="chip crate" href="#crate-{}">{}</a>'.format(u, html.escape(u.replace("wrendns-", "") if u != "wrendns" else "binary"))
                    for u in used))
            items.append("<li><b>{}</b><p>{}</p>{}</li>".format(html.escape(it["name"]), html.escape(it["why"]), where))
        stack.append('<article class="card stack-card"><h3>{}</h3><ul class="stack-list">{}</ul></article>'.format(
            html.escape(g["group"]), "".join(items)))
    stack = ['<div class="stack-grid">'] + stack + ["</div>"]

    # The release gates, straight from spec/00 §5.
    gates = []
    in5 = False
    for line in read(os.path.join(ROOT, "spec", "00-overview.md")).splitlines():
        if line.startswith("## 5."):
            in5 = True
            continue
        if in5 and line.startswith("## "):
            break
        m = re.match(r"^\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*$", line)
        if in5 and m and m.group(1) not in ("Metric",) and not set(m.group(1)) <= set("-: "):
            gates.append("<tr><td>{}</td><td>{}</td></tr>".format(html.escape(m.group(1)), html.escape(m.group(2))))
    if not gates:
        sys.exit("spec/00 §5 has no metrics table")

    total_files, total_lines = 0, 0
    for name in crates:
        f, l = rust_stats(os.path.join(ROOT, "crates", name, "src"))
        total_files, total_lines = total_files + f, total_lines + l
    page = page.replace("<!-- @arch-stats -->", "{} crates · {:,} lines of Rust in {} files · {} decisions recorded (ADRs)".format(
        len(crates), total_lines, total_files, len(adrs)))
    page = page.replace("<!-- @arch-diagram -->", svg)
    page = page.replace("<!-- @arch-details -->", "\n".join(details))
    page = page.replace("<!-- @arch-pipeline -->", "\n".join(pipe))
    page = page.replace("<!-- @arch-cluster -->", cards(arch["cluster"]))
    page = page.replace("<!-- @arch-agents -->", cards(arch["agents"]))
    page = page.replace("<!-- @arch-stack -->", "\n".join(stack))
    page = page.replace("<!-- @arch-formats -->", cards(arch["formats"], "name"))
    page = page.replace("<!-- @arch-gates -->", "\n".join(gates))
    return page


def expand_ids(text):
    """'UPS-001, 005, 006' -> {'UPS-001','UPS-005','UPS-006'}"""
    ids = set()
    for m in re.finditer(r"([A-Z]{3})-(\d{3})((?:\s*,\s*\d{3})*)", text):
        prefix = m.group(1)
        ids.add("{}-{}".format(prefix, m.group(2)))
        for extra in re.findall(r"\d{3}", m.group(3)):
            ids.add("{}-{}".format(prefix, extra))
    return ids


def rfcs_in(text):
    out = set()
    for m in re.finditer(r"RFC\s*(\d{4})(?:\s*[–-]\s*(\d{4}))?", text):
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        if hi - lo <= 10:
            out.update(str(n) for n in range(lo, hi + 1))
    return out


def coverage_errors(data):
    """DOC-004: every RFC cited by a requirement of a ticked task must be listed."""
    roadmap = read(os.path.join(ROOT, "spec", "10-roadmap-and-tasks.md"))
    reqs_md = read(os.path.join(ROOT, "spec", "01-requirements.md"))
    ticked = set()
    for line in roadmap.splitlines():
        if line.startswith("- [x]"):
            # Only the requirement list in *( … )*, not IDs mentioned in notes.
            for group in re.findall(r"\*\(([^)]*)\)\*", line):
                ticked |= expand_ids(group)
    row_rfcs = {}
    for line in reqs_md.splitlines():
        m = re.match(r"\|\s*([A-Z]{3}-\d{3})\s*\|", line)
        if m:
            row_rfcs[m.group(1)] = rfcs_in(line)
    listed = set()
    for s in data["standards"]:
        listed |= rfcs_in("RFC " + s["rfc"] + " " + s["title"])
    errors = []
    for req in sorted(ticked):
        for rfc in sorted(row_rfcs.get(req, ())):
            if rfc not in listed:
                errors.append("{} (ticked) cites RFC {} but site/data/standards.json does not list it".format(req, rfc))
    return errors


def link_errors(out_dir, names):
    errors = []
    for name in names:
        text = read(os.path.join(out_dir, name))
        for ref in re.findall(r'(?:href|src)="([^"#]+)"', text):
            if re.match(r"^(https?:|mailto:)", ref):
                continue
            if not os.path.exists(os.path.join(out_dir, ref)):
                errors.append("{}: broken link {}".format(name, ref))
    return errors


def main():
    check_only = "--check" in sys.argv
    out = tempfile.mkdtemp() if check_only else os.path.join(SITE, "_site")
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    shutil.copytree(os.path.join(SITE, "assets"), os.path.join(out, "assets"))
    shutil.copyfile(SOCIAL_IMAGE_SRC, os.path.join(out, SOCIAL_IMAGE_PATH))
    header = read(os.path.join(SITE, "partials", "header.html"))
    footer = read(os.path.join(SITE, "partials", "footer.html")).replace("@@BUILD@@", build_stamp())
    data = json.loads(read(os.path.join(SITE, "data", "standards.json")))
    for s in data["standards"]:
        if s["status"] not in STATUS_ORDER:
            sys.exit("standards.json: bad status {!r} for RFC {}".format(s["status"], s["rfc"]))
    arch = json.loads(read(os.path.join(SITE, "data", "architecture.json")))
    site_cfg = json.loads(read(os.path.join(SITE, "data", "site.json")))
    swa_cfg = json.loads(read(os.path.join(SITE, "staticwebapp.config.json")))
    adrs, reqs = repo_ids()
    values_rows = parse_values(read(HELM_VALUES))
    header = render_support_nav(header, site_cfg)
    written, linked = [], {}
    for name in PAGES:
        page = read(os.path.join(SITE, name))
        slug = name[:-5]
        h = header.replace('data-page="{}"'.format(slug), 'data-page="{}" aria-current="page"'.format(slug))
        # A page inside the Reference menu marks the menu as current too.
        h = re.sub(r'<details class="sub" data-group="([^"]*)">',
                   lambda m: '<details class="sub{}">'.format(" current" if slug in m.group(1).split() else ""), h)
        page = page.replace("<!-- @header -->", h).replace("<!-- @footer -->", footer)
        if name == "config.html":
            page = render_config(page, json.loads(read(os.path.join(ROOT, "docs", "config-schema.json"))))
        if name == "helm-values.html":
            page = render_helm_values(page, values_rows)
        if name == "glossary.html":
            page = render_glossary(page)
        if name == "performance.html":
            page, bench_files = render_bench(page)
            os.makedirs(os.path.join(out, "data", "bench"), exist_ok=True)
            for bf in bench_files:
                shutil.copy(os.path.join(BENCH_DIR, bf), os.path.join(out, "data", "bench", bf))
        if name == "standards.html":
            page = render_standards(page, data)
        if name in ("download.html", "support.html", "thanks.html"):
            page = render_support(page, site_cfg)
        if name == "index.html":
            page = render_support_home(page, site_cfg)
        if name in LEGAL:
            title, body = render_legal(read(os.path.join(ROOT, "docs", "legal", LEGAL[name])))
            page = page.replace("<!-- @legal-title -->", html.escape(title)).replace("<!-- @legal -->", body)
        if name == "nerds.html":
            page = render_nerds(page, arch, adrs, reqs)
        # The decisions index and its part pages come from one template.
        if name == "decisions.html" and not PUBLISH_DECISIONS:
            generated = {name: page.replace("<!-- @decisions-summary -->", DECISIONS_PAUSED).replace("<!-- @decisions -->", "")}
        else:
            generated = render_decisions(page, reqs) if name == "decisions.html" else {name: page}
        for gname, gpage in generated.items():
            if "[confirm" in gpage and gname in LEGAL:
                sys.exit("{}: a [confirm] marker reached the public page".format(gname))
            if "<!-- @" in gpage:
                sys.exit("{}: unreplaced marker".format(gname))
            # The licence wording is checked on the page as written, links included.
            linked[gname] = gpage
            if not repo_public(site_cfg):
                gpage = unlink_repo(gpage)
            with open(os.path.join(out, gname), "w", encoding="utf-8") as f:
                f.write(add_social_tags(gname, gpage))
            written.append(gname)
    shutil.copyfile(os.path.join(SITE, "staticwebapp.config.json"), os.path.join(out, "staticwebapp.config.json"))
    built = {n: read(os.path.join(out, n)) for n in written}
    errors = licence_errors(footer, linked) + repo_link_errors(site_cfg, built) + (
        coverage_errors(data) + nerds_errors(arch, adrs, reqs) + helm_values_errors(values_rows) + link_errors(out, written)
        + ["brand: " + p for p in brand.problems()] + site_config_errors(site_cfg) + swa_errors(swa_cfg) + csp_errors(out, written)
    )
    for e in errors:
        print("error: " + e, file=sys.stderr)
    if errors:
        sys.exit(1)
    sizes = {n: os.path.getsize(os.path.join(out, n)) for n in written}
    for n, sz in sizes.items():
        if sz > 500 * 1024:
            sys.exit("{} is {} KiB (> 500 KiB page budget, DOC-005)".format(n, sz // 1024))
    print("site OK: " + ", ".join("{} {:.1f} KiB".format(n, sz / 1024) for n, sz in sizes.items()))
    if not check_only:
        print("built into " + out)


if __name__ == "__main__":
    main()
