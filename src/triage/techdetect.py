"""Technology detection: which server, language, framework and libraries a target appears to use.

It only reads responses the scan already fetched (headers, cookie names, HTML), so it sends nothing extra.
Each result records the evidence it came from, because fingerprints can be hidden or faked: they are hints
for the tester, not findings. A detected version is reported as seen; this module does not look up whether
that version has known vulnerabilities (that needs an up-to-date CVE feed, which the lab is not connected to).
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

_V = r"v?(\d+(?:\.\d+){0,3})"


@dataclass(frozen=True)
class Tech:
    name: str
    category: str           # Web server, Language, Framework, CMS, JavaScript library, ...
    version: str
    evidence: str
    url: str


# (header, regex, name, category): a regex group 1, when present, is the version.
HEADER_RULES = [
    ("server", rf"nginx(?:/{_V})?", "nginx", "Web server"),
    ("server", rf"Apache(?:/{_V})?", "Apache HTTP Server", "Web server"),
    ("server", rf"Microsoft-IIS(?:/{_V})?", "Microsoft IIS", "Web server"),
    ("server", rf"lighttpd(?:/{_V})?", "lighttpd", "Web server"),
    ("server", rf"Apache-Coyote(?:/{_V})?", "Apache Tomcat (Coyote)", "Web server"),
    ("server", rf"Jetty(?:\({_V})?", "Jetty", "Web server"),
    ("server", rf"openresty(?:/{_V})?", "OpenResty", "Web server"),
    ("server", rf"cloudflare", "Cloudflare", "CDN"),
    ("server", rf"gunicorn(?:/{_V})?", "Gunicorn", "Web server"),
    ("server", rf"Werkzeug(?:/{_V})?", "Werkzeug (Flask)", "Web server"),
    ("server", rf"Kestrel", "Kestrel (ASP.NET Core)", "Web server"),
    ("server", rf"Caddy", "Caddy", "Web server"),
    ("server", rf"PHP(?:/{_V})?", "PHP", "Language"),
    ("server", rf"OpenSSL(?:/{_V}[a-z]?)?", "OpenSSL", "Library"),
    ("server", rf"Debian|Ubuntu|CentOS|Red Hat|Win64|Win32", "Operating system named in Server header", "Operating system"),
    ("x-powered-by", rf"PHP(?:/{_V})?", "PHP", "Language"),
    ("x-powered-by", rf"Express", "Express", "Framework"),
    ("x-powered-by", rf"ASP\.NET", "ASP.NET", "Framework"),
    ("x-powered-by", rf"Next\.js(?: {_V})?", "Next.js", "Framework"),
    ("x-powered-by", rf"Servlet(?:/{_V})?", "Java Servlet", "Language"),
    ("x-powered-by", rf"JSP(?:/{_V})?", "JSP", "Language"),
    ("x-aspnet-version", rf"{_V}", "ASP.NET", "Framework"),
    ("x-aspnetmvc-version", rf"{_V}", "ASP.NET MVC", "Framework"),
    ("x-generator", rf"Drupal(?: {_V})?", "Drupal", "CMS"),
    ("x-drupal-cache", r".", "Drupal", "CMS"),
    ("x-varnish", r".", "Varnish", "Cache"),
    ("via", r"varnish", "Varnish", "Cache"),
    ("x-recruiting", r".", "OWASP Juice Shop", "Application"),
]
COOKIE_RULES = [
    ("PHPSESSID", "PHP", "Language"), ("JSESSIONID", "Java (servlet container)", "Language"),
    ("ASP.NET_SessionId", "ASP.NET", "Framework"), ("ASPSESSIONID", "Classic ASP", "Framework"),
    ("connect.sid", "Express", "Framework"), ("laravel_session", "Laravel", "Framework"),
    ("XSRF-TOKEN", "Angular or Laravel (XSRF-TOKEN cookie)", "Framework"), ("csrftoken", "Django", "Framework"),
    ("_rails_session", "Ruby on Rails", "Framework"), ("wordpress_", "WordPress", "CMS"),
    ("wp-settings-", "WordPress", "CMS"), ("ci_session", "CodeIgniter", "Framework"),
    ("CFID", "Adobe ColdFusion", "Language"), ("security", "DVWA (security level cookie)", "Application"),
]
BODY_RULES = [
    (rf'<meta[^>]{{1,200}}name=["\']generator["\'][^>]{{1,200}}content=["\']WordPress ?{_V}?', "WordPress", "CMS"),
    (rf'<meta[^>]{{1,200}}name=["\']generator["\'][^>]{{1,200}}content=["\']Joomla!? ?{_V}?', "Joomla", "CMS"),
    (rf'<meta[^>]{{1,200}}name=["\']generator["\'][^>]{{1,200}}content=["\']Drupal ?{_V}?', "Drupal", "CMS"),
    (r"/wp-content/|/wp-includes/", "WordPress", "CMS"),
    (rf'ng-version=["\']{_V}', "Angular", "JavaScript framework"),
    (r"<app-root", "Angular (app-root element)", "JavaScript framework"),
    (r"__NEXT_DATA__", "Next.js", "Framework"),
    (r"/_nuxt/", "Nuxt", "Framework"),
    (r"data-reactroot|react-dom", "React", "JavaScript library"),
    (r"Vue\.js|data-v-[0-9a-f]{8}", "Vue.js", "JavaScript framework"),
    (rf"jquery[.-]{_V}(?:\.min)?\.js", "jQuery", "JavaScript library"),
    (rf"bootstrap(?:\.min)?\.(?:css|js)\?ver={_V}|bootstrap@{_V}", "Bootstrap", "UI framework"),
    (r"Damn Vulnerable Web Application", "DVWA", "Application"),
    (r"OWASP Juice Shop", "OWASP Juice Shop", "Application"),
    (r"OWASP Benchmark", "OWASP Benchmark", "Application"),
    (rf"Apache Tomcat/{_V}", "Apache Tomcat", "Web server"),
    (r"Whitelabel Error Page", "Spring Boot", "Framework"),
    (r"csrfmiddlewaretoken", "Django", "Framework"),
]
MAX_RESULTS = 40


def _ver(m: re.Match) -> str:
    return next((g for g in m.groups() if g), "")


def detect(responses) -> list[dict]:
    """Responses with .url, .headers [(name, value)], .body. Returns unique technologies (with versions when seen)."""
    found: dict[tuple[str, str], Tech] = {}

    def add(name, cat, version, evidence, url):
        key = (name, version or "")
        if key in found:
            return
        if not version and any(k[0] == name for k in found):
            return                              # already known with a version
        if version:
            found.pop((name, ""), None)
        found[key] = Tech(name, cat, version or "", evidence[:200], url)

    for r in responses:
        for hname, hval in r.headers:
            hl = hname.lower()
            for h, rx, name, cat in HEADER_RULES:
                if h == hl:
                    m = re.search(rx, hval, re.I)
                    if m:
                        add(name, cat, _ver(m), f"{hname}: {hval}", r.url)
            if hl == "set-cookie":
                cname = hval.split("=", 1)[0].strip()
                for prefix, name, cat in COOKIE_RULES:
                    if cname == prefix or (prefix.endswith(("_", "-")) and cname.startswith(prefix)):
                        add(name, cat, "", f"Set-Cookie: {cname}=…", r.url)
        body = r.body[:200_000] if r.body else ""
        for rx, name, cat in BODY_RULES:
            m = re.search(rx, body, re.I)
            if m:
                add(name, cat, _ver(m), m.group(0)[:120], r.url)
    out = sorted(found.values(), key=lambda t: (t.category, t.name))
    return [asdict(t) for t in out[:MAX_RESULTS]]
