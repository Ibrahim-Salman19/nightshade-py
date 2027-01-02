"""The page and the deployment config must agree with each other."""

import json
import re

import dev_server
from api.index import ATTACK_NAMES


def page():
    with open("public/index.html", encoding="utf-8") as fh:
        return fh.read()


def test_page_runs_under_its_content_security_policy():
    csp = dev_server.SITE_HEADERS["Content-Security-Policy"]
    assert "script-src 'self';" in csp
    assert "style-src 'self';" in csp
    html = page()
    inline = re.findall(r"<script(?![^>]*\bsrc=)([^>]*)>", html)
    assert all('type="text/plain"' in attrs for attrs in inline)
    assert "<style" not in html
    assert not re.search(r"\son\w+=", html)  # inline event handlers


def test_page_ids_used_by_the_script_exist():
    with open("public/app.js", encoding="utf-8") as fh:
        js = fh.read()
    used = set(re.findall(r"\$\('#([\w-]+)'\)", js))
    defined = set(re.findall(r'\bid="([\w-]+)"', page()))
    assert len(used) > 20
    assert used <= defined


def test_every_attack_is_on_the_page():
    with open("public/app.js", encoding="utf-8") as fh:
        listed = re.findall(r"\{ id: '(\w+)', label:", fh.read())
    assert sorted(listed) == sorted(ATTACK_NAMES)
    assert sorted(set(re.findall(r'data-attack="(\w+)"', page()))) == sorted(ATTACK_NAMES)


def test_deploy_bundle_excludes_pyproject():
    with open(".vercelignore", encoding="utf-8") as fh:
        assert "pyproject.toml" in fh.read().splitlines()
    with open("requirements.txt", encoding="utf-8") as fh:
        assert re.search(r"^google-genai==1\.", fh.read(), re.M)
    with open("vercel.json", encoding="utf-8") as fh:
        limit = json.load(fh)["functions"]["api/index.py"]["maxDuration"]
    from api.index import EMBED_BUDGET_S
    from nightshade.gemini import TIMEOUT_S

    assert limit - 15 >= max(EMBED_BUDGET_S, TIMEOUT_S)


def test_the_page_sends_only_fields_the_api_knows():
    with open("public/app.js", encoding="utf-8") as fh:
        js = fh.read()
    with open("api/index.py", encoding="utf-8") as fh:
        api = fh.read()
    sent = set(re.findall(r"\bbody\.(\w+) =", js))
    for fields in re.findall(r"var body = \{([^}]*)\}|api\('/api/\w+', \{([^}]*)\}", js):
        sent |= set(re.findall(r"(\w+):", "".join(fields)))
    assert {"code", "key", "attack", "original"} <= sent
    assert all(f'body.get("{name}"' in api for name in sent)
