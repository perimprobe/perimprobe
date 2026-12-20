from perimprobe.analyze import rank_hosts, score_host
from perimprobe.cli import _normalize_argv
from perimprobe.recon import analyze_text, extract_links
from perimprobe.report import to_markdown


def test_analyze_text_finds_endpoint_and_secret():
    text = '''
    const api = "/api/v1/users";
    const key = "api_key=abcd1234efgh5678";
    '''
    out = analyze_text(text, source_url="https://example.com/app.js")
    assert "/api/v1/users" in out["endpoints"]
    assert any(s["type"] == "generic_secret" for s in out["secrets"])


def test_score_host_rewards_interesting_host_and_endpoints():
    item = {
        "host": "api.staging.example.com",
        "urls": [{"status": 200, "title": "API Docs", "server": "nginx"}],
        "endpoints": ["/api/v1/users", "/graphql"],
        "secrets": [],
        "js_files": [],
    }
    scored = score_host(item)
    assert scored["score"] > 20
    assert "interesting hostname" in scored["reasons"]


def test_rank_hosts_sorts_by_score():
    hosts = [
        {"host": "a.example.com", "urls": [{"status": 404}], "score": 1},
        {"host": "api.example.com", "urls": [{"status": 200, "title": "Admin"}], "endpoints": ["/api"], "secrets": []},
    ]
    ranked = rank_hosts(hosts)
    assert ranked[0]["host"] == "api.example.com"


def test_normalize_argv_allows_bare_domain():
    assert _normalize_argv(["example.com", "--llm"]) == ["recon", "example.com", "--llm"]
    assert _normalize_argv(["report", "in.json"]) == ["report", "in.json"]


def test_extract_links_finds_anchor_img_and_form():
    html = '''
    <a href="/login">Login</a>
    <img src="/static/app.js">
    <form action="/api/v1/session"></form>
    <script src="https://cdn.other.com/x.js"></script>
    '''
    links = extract_links(html, "https://example.com/")
    assert "https://example.com/login" in links
    assert "https://example.com/static/app.js" in links
    assert "https://example.com/api/v1/session" in links
    assert "https://cdn.other.com/x.js" not in links


def test_analyze_text_finds_stripe_key():
    fake_key = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    out = analyze_text(f'const key = "{fake_key}";')
    assert any(s["type"] == "stripe_key" for s in out["secrets"])


def test_markdown_includes_llm_triage():
    report = {
        "domain": "example.com",
        "generated_at": "2026-12-20T00:00:00+00:00",
        "summary": {},
        "hosts": [],
        "llm_triage": {"ok": True, "triage": "test triage note"},
    }
    md = to_markdown(report)
    assert "## LLM triage" in md
    assert "test triage note" in md
