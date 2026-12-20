from perimprobe.analyze import rank_hosts, score_host
from perimprobe.recon import analyze_text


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
