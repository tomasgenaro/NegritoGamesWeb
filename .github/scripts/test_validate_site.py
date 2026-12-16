"""Offline checks against a disposable Pages tree."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import validate_site as site


class SiteTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        page = (f'<head><meta http-equiv="Content-Security-Policy" content="{site.CSP}">'
                f'<meta name="referrer" content="{site.REFERRER}"></head><body></body>')
        for name in site.REQUIRED:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(page if name in site.PAGES else "", encoding="utf-8")
        self.links = self.root / ".well-known/assetlinks.json"
        self.links.parent.mkdir(exist_ok=True)
        # Only the public association document is needed from the checkout.
        original = Path(__file__).resolve().parents[2] / ".well-known/assetlinks.json"
        self.approved = original.read_bytes().replace(b"\r\n", b"\n")
        self.links.write_bytes(self.approved)

    def test_approved_links_and_repository_files(self):
        for name in site.REPO_ONLY:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        for ending in (b"\n", b"\r\n"):
            with self.subTest(ending=ending):
                self.links.write_bytes(self.approved.replace(b"\n", ending))
                files = site.validate_site(self.root)
                self.assertIn(self.links, files)
                self.assertTrue(all(".github" not in p.parts for p in files))

    def test_missing_association(self):
        self.links.unlink()
        with self.assertRaisesRegex(ValueError, "assetlinks"):
            site.validate_site(self.root)

    def test_changed_association(self):
        for field, value in (("package_name", "example.invalid.demo"),
                             ("sha256_cert_fingerprints", [":".join(["00"] * 32)]),
                             ("relation", ["example.invalid/other"])):
            with self.subTest(field=field):
                data = json.loads(self.approved)
                entry = data[0] if field == "relation" else data[0]["target"]
                entry[field] = value
                self.links.write_text(json.dumps(data), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "assetlinks"):
                    site.validate_site(self.root)

    def test_unexpected_domain(self):
        (self.root / "CNAME").write_text("other.example.invalid\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "CNAME"):
            site.validate_site(self.root)

    def test_unlisted_file(self):
        (self.root / "internal-notes.txt").touch()
        with self.assertRaisesRegex(ValueError, "Unexpected file"):
            site.validate_site(self.root)
