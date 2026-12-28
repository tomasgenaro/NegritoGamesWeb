"""Validate the static Pages checkout and enumerate only its public files."""
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit


CSP = ("default-src 'none'; base-uri 'none'; script-src 'none'; object-src 'none'; "
       "frame-src 'none'; form-action 'none'; img-src 'self'; font-src 'self'; "
       "style-src 'self'; connect-src 'none'")
REFERRER = "strict-origin-when-cross-origin"
PAGES = {"index.html", "en/index.html", "404.html", "toony-gummy/privacidad/index.html",
         "en/toony-gummy/privacy/index.html"}
GOOGLE = "google2bee343108f64c7d.html"
ASSETS = {
    "Fredoka.ttf", "OFL.txt", "app-store-icon.png", "card-back.webp", "card-menta.webp",
    "chest-daily-open.webp", "chest-weekly-open.webp", "negrito-puppy.webp",
    "sky-peach.webp", "sky-mint.webp", "sky-lavender.webp",
    "scene-loop.png", "scene-mosaic.png", "scene-bath.png", "scene-fruit.png",
    "card-rescue.png", "scene-accessories.png",
    *(f"goal-{kind}.webp" for kind in ("free", "long_chain", "specials", "focus", "sort", "rush", "my_gummy", "days")),
    "google-play-wordmark.png", "my-gummy-static-poses.png", "negrito-games.png",
    "serviciotech-logo.png", "toony-gummy.png", "toony-icon.png",
    *(f"gummy-{color}.png" for color in ("menta", "rosa", "miel", "lavanda")),
    *(f"{color}-ojos.png" for color in ("menta", "rosa", "miel", "lavanda")),
    *(f"play-{mode}.webp" for mode in ("libre", "foco", "ordenar", "rush")),
}
APP_LINKS = ".well-known/assetlinks.json"
# Review the package, relation and signing fingerprints before rotating this pin.
APP_LINKS_SHA256 = "182ae44e9d6136efc7232a3dcee903685811fdedf4302396e97c7eba91fb7868"
REQUIRED = PAGES | {"robots.txt", "sitemap.xml", "site.css", ".nojekyll", APP_LINKS} | {
    "assets/" + name for name in ASSETS
}
PUBLIC = REQUIRED | {"CNAME", GOOGLE}
REPO_ONLY = {".github/scripts/validate_site.py", ".github/scripts/test_validate_site.py",
             ".github/workflows/site-security.yml"}


def public_files(root, *, obsolete=()):
    """Inspect before copying or packaging, without descending into Git metadata."""
    files = []
    def visit(folder):
        for path in folder.iterdir():
            name = path.relative_to(root).as_posix()
            if name == ".git":
                continue
            if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
                raise ValueError(f"Linked path: {name}")
            if path.is_dir():
                if not any(p.startswith(name + "/") for p in PUBLIC | REPO_ONLY):
                    raise ValueError(f"Unexpected directory: {name}")
                visit(path)
            elif name in PUBLIC and path.is_file():
                files.append(path)
            elif (name not in REPO_ONLY and name not in obsolete) or not path.is_file():
                raise ValueError(f"Unexpected file: {name}")
    visit(root)
    return sorted(files)


TAGS = set("html head meta title link body a span img header nav main section div h1 h2 h3 "
           "p b em br ul li article figure details summary footer svg path".split())
ATTRS = {
    "html": {"lang"}, "meta": {"name", "content", "charset", "property", "http-equiv"},
    "link": {"rel", "href", "type", "hreflang"}, "a": {"href", "target", "rel", "lang", "hreflang"},
    "img": {"src", "alt", "width", "height", "loading", "decoding"},
    "svg": {"width", "height", "viewbox", "fill"},
    "path": {"d", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin"},
}
GLOBAL = {"class", "id", "role", "aria-label", "aria-labelledby", "aria-hidden", "aria-current"}


def validate_tag(tag, attrs):
    a = dict(attrs)
    if tag not in TAGS or len(a) != len(attrs) or a.keys() - GLOBAL - ATTRS.get(tag, set()):
        raise ValueError(f"Unexpected element or attribute on <{tag}>")
    if "http-equiv" in a and (a["http-equiv"].lower() != "content-security-policy" or a.get("content") != CSP):
        raise ValueError("Unexpected http-equiv directive")
    if tag == "link" and a.get("rel") not in {"stylesheet", "icon", "canonical", "alternate"}:
        raise ValueError("Unexpected link relation")
    if tag == "a" and "target" in a and (a["target"] != "_blank" or
            not {"noopener", "noreferrer"}.issubset((a.get("rel") or "").split())):
        raise ValueError("Unprotected link target")
    for key in {"src", "href"} & a.keys():
        value = a[key]
        if not value or any(ord(c) < 33 for c in value) or "\\" in value or value.startswith("//"):
            raise ValueError(f"Invalid {key}")
        url = urlsplit(value)
        if not url.scheme and not url.netloc:
            continue
        if tag == "a" and url.scheme == "mailto" and not url.netloc:
            continue
        if url.scheme == "https" and url.hostname and (tag == "a" or
                (tag == "link" and a.get("rel") in {"canonical", "alternate"})):
            continue
        raise ValueError(f"Unexpected URL in <{tag}>")


class PageSecurity(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_head = False
        self.csp = self.referrer = 0

    def handle_starttag(self, tag, attrs):
        validate_tag(tag, attrs)
        a = dict(attrs)
        if tag == "head":
            self.in_head = True
        if tag == "meta" and "http-equiv" in a:
            if not self.in_head:
                raise ValueError("CSP outside head")
            self.csp += 1
        if tag == "meta" and a.get("name") == "referrer":
            if not self.in_head or a.get("content") != REFERRER:
                raise ValueError("Invalid referrer policy")
            self.referrer += 1
        if tag in {"link", "body"} and (self.csp, self.referrer) != (1, 1):
            raise ValueError("Missing or late browser policies")

    def handle_endtag(self, tag):
        if tag == "head":
            self.in_head = False


def validate_site(root):
    files = public_files(root)
    missing = REQUIRED - {p.relative_to(root).as_posix() for p in files}
    if missing:
        raise ValueError(f"Missing public files: {sorted(missing)}")
    association = (root / APP_LINKS).read_bytes().replace(b"\r\n", b"\n")
    if sha256(association).hexdigest() != APP_LINKS_SHA256:
        raise ValueError(f"Review changes to {APP_LINKS} before publishing")
    # Pages may remove CNAME. Never recreate it during a build.
    cname = root / "CNAME"
    if cname.exists() and cname.read_text(encoding="ascii").removesuffix("\n") != "www.negritogames.com.ar":
        raise ValueError("Unexpected CNAME")
    for name in sorted(PAGES):
        parser = PageSecurity()
        try:
            parser.feed((root / name).read_text(encoding="utf-8"))
            parser.close()
            if (parser.csp, parser.referrer) != (1, 1):
                raise ValueError("Missing or repeated policy")
        except ValueError as error:
            raise ValueError(f"{name}: {error}") from error
    if (root / GOOGLE).exists() and (root / GOOGLE).read_text().strip() != "google-site-verification: " + GOOGLE:
        raise ValueError("Changed verification document")
    return files


if __name__ == "__main__":
    print(f"Validated {len(validate_site(Path(__file__).resolve().parents[2]))} public files.")
