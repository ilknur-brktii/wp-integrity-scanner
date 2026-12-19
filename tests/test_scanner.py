import hashlib
import json
from pathlib import Path

import pytest

from wp_integrity_scanner.cli import main, scan
from wp_integrity_scanner.core import detect_version, is_wordpress_root


def md5(text: str) -> str:
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


CORE_FILES = {
    "index.php": "<?php define('WP_USE_THEMES', true); require __DIR__ . '/wp-blog-header.php';",
    "wp-blog-header.php": "<?php // blog header",
    "wp-includes/version.php": "<?php\n$wp_version = '6.7.1';\n",
    "wp-includes/functions.php": "<?php function wp_original() { return 1; }",
    "wp-admin/index.php": "<?php // admin",
}


@pytest.fixture
def site(tmp_path: Path):
    root = tmp_path / "site"
    for rel, content in CORE_FILES.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    (root / "wp-content" / "uploads" / "2026").mkdir(parents=True)
    (root / "wp-content" / "plugins").mkdir(parents=True)
    (root / "wp-config.php").write_text(
        "<?php\ndefine('DB_NAME','x');\ndefine('AUTH_KEY','random-strong-key');\n"
        "$table_prefix = 'abc_';\ndefine('DISALLOW_FILE_EDIT', true);\n"
    )
    (root / "wp-config.php").chmod(0o640)
    checksums = {rel: md5(content) for rel, content in CORE_FILES.items()}
    cfile = tmp_path / "checksums.json"
    cfile.write_text(json.dumps({"checksums": checksums}))
    return root, cfile


def titles(result):
    return {f.title for f in result.findings}


def test_detects_wordpress_and_version(site):
    root, _ = site
    assert is_wordpress_root(root)
    assert detect_version(root) == "6.7.1"


def test_clean_site_has_no_high_findings(site):
    root, cfile = site
    result = scan(root, checksums_file=cfile)
    counts = result.counts()
    assert counts["critical"] == 0 and counts["high"] == 0, result.to_dict()


def test_modified_and_missing_core_files(site):
    root, cfile = site
    (root / "wp-includes" / "functions.php").write_text("<?php function wp_original() { return 2; }")
    (root / "wp-blog-header.php").unlink()
    t = titles(scan(root, checksums_file=cfile))
    assert "Core file modified" in t
    assert "Core file missing" in t


def test_unexpected_php_in_core_dir_and_root(site):
    root, cfile = site
    (root / "wp-includes" / "class-wp-cache-helper.php").write_text("<?php // innocent looking")
    (root / "wp-l0gin.php").write_text("<?php // fake login")
    t = titles(scan(root, checksums_file=cfile))
    assert "Unexpected file in core directory" in t
    assert "Unexpected PHP file in site root" in t


def test_malware_signatures(site):
    root, cfile = site
    plugin = root / "wp-content" / "plugins" / "seo-helper.php"
    plugin.write_text(
        "<?php\n"
        "@eval(base64_decode('ZWNobyAiaGFja2VkIjs='));\n"
        "if(isset($_POST['c'])){ system($_POST['c']); }\n"
    )
    result = scan(root, checksums_file=cfile)
    hits = [f for f in result.findings if f.path.endswith("seo-helper.php")]
    assert {f.title for f in hits} >= {"eval of decoded payload", "Code execution from request input"}
    assert all(f.severity == "critical" for f in hits if f.title == "eval of decoded payload")
    assert any(f.line == 2 for f in hits)


def test_php_in_uploads_and_image(site):
    root, cfile = site
    uploads = root / "wp-content" / "uploads" / "2026"
    (uploads / "cache.php").write_text("<?php echo 1;")
    (uploads / "logo.ico").write_text("<?php eval($_REQUEST['x']); ?>")
    t = titles(scan(root, checksums_file=cfile))
    assert "Executable PHP in uploads folder" in t
    assert "PHP code inside image file" in t


def test_config_checks(site):
    root, cfile = site
    (root / "wp-config.php").write_text(
        "<?php\ndefine('WP_DEBUG', true);\n$table_prefix = 'wp_';\n"
        "define('AUTH_KEY','put your unique phrase here');\n"
    )
    (root / "wp-config.php").chmod(0o666)
    t = titles(scan(root, checksums_file=cfile))
    assert {"WP_DEBUG is enabled", "Default table prefix 'wp_'", "Default security keys",
            "Dashboard file editor is enabled", "wp-config.php is world-writable"} <= t


def test_cli_exit_codes_and_reports(site, tmp_path):
    root, cfile = site
    assert main([str(root), "--checksums", str(cfile), "--no-color"]) == 0
    (root / "wp-content" / "uploads" / "2026" / "x.php").write_text("<?php")
    out_json, out_html = tmp_path / "r.json", tmp_path / "r.html"
    code = main([str(root), "--checksums", str(cfile), "--json", str(out_json), "--html", str(out_html), "--no-color"])
    assert code == 1
    data = json.loads(out_json.read_text())
    assert data["wp_version"] == "6.7.1" and data["counts"]["high"] >= 1
    assert "WordPress Integrity Report" in out_html.read_text()


def test_rejects_non_wordpress_folder(tmp_path):
    assert main([str(tmp_path)]) == 2


def test_network_failure_does_not_stop_heuristics(site, monkeypatch):
    root, _ = site
    import wp_integrity_scanner.core as core

    def boom(*a, **k):
        raise OSError("offline")

    monkeypatch.setattr(core, "fetch_checksums", boom)
    result = scan(root)
    assert any("skipped" in e for e in result.errors)
    assert result.files_scanned > 0


def test_php_hidden_in_jpg_and_cache_folder_is_scanned(site):
    root, cfile = site
    (root / "wp-content" / "uploads" / "2026" / "photo.jpg").write_bytes(b"\xff\xd8\xff\xe0JFIF<?php system($_GET['c']); ?>")
    cache = root / "wp-includes" / "cache"
    cache.mkdir()
    (cache / "x.php").write_text("<?php @eval(base64_decode('aGk='));")
    result = scan(root, checksums_file=cfile)
    t = titles(result)
    assert "PHP code inside image file" in t
    assert any(f.path == "wp-includes/cache/x.php" and f.title == "eval of decoded payload" for f in result.findings)


def test_server_config_persistence_tricks(site):
    root, cfile = site
    (root / "wp-content" / "uploads" / ".htaccess").write_text("AddHandler application/x-httpd-php .jpg\n")
    (root / ".user.ini").write_text("auto_prepend_file=/tmp/.x.php\n")
    t = titles(scan(root, checksums_file=cfile))
    assert "Non-PHP extension executed as PHP" in t
    assert "Auto-prepended or appended PHP file" in t


def test_harmless_server_files_not_flagged(site):
    root, cfile = site
    (root / "wp-admin" / "error_log").write_text("PHP Notice: something")
    result = scan(root, checksums_file=cfile)
    assert not any(f.path == "wp-admin/error_log" for f in result.findings)


def test_js_eval_atob(site):
    root, cfile = site
    js = root / "wp-content" / "plugins" / "x.js"
    js.write_text("var a=1;eval(atob('YWxlcnQoMSk='));")
    assert "JavaScript eval of decoded payload" in titles(scan(root, checksums_file=cfile))


def test_huge_minified_line_is_fast(site):
    import time as _t
    root, cfile = site
    blob = ("'" + "a" * 50 + "'" + "/x/" * 10 + ";") * 60000   # ~4 MB single line of quotes and slashes
    (root / "wp-content" / "plugins" / "bundle.php").write_text("<?php preg_replace(" + blob)
    start = _t.time()
    scan(root, checksums_file=cfile)
    assert _t.time() - start < 10
