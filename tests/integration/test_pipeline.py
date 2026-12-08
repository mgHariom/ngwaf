import pytest
import httpx

pytestmark = pytest.mark.integration


@pytest.mark.asyncio
async def test_health_endpoint(async_client: httpx.AsyncClient, waf_url: str):
    resp = await async_client.get(f"{waf_url}/__waf/health")
    assert resp.status_code == 200
    data = resp.json()
    assert "status" in data
    assert "redis" in data
    assert "backend" in data


@pytest.mark.asyncio
async def test_clean_request_passes_with_security_headers(
    async_client: httpx.AsyncClient, waf_url: str
):
    resp = await async_client.get(f"{waf_url}/login.php")
    # Clean traffic should reach DVWA and return 200
    assert resp.status_code in (200, 302)

    # Verify security response hardening headers
    headers = {k.lower(): v for k, v in resp.headers.items()}
    assert headers.get("x-content-type-options") == "nosniff"
    assert headers.get("x-frame-options") == "DENY"
    assert "referrer-policy" in headers
    assert "content-security-policy" in headers

    # Disclosure headers stripped
    assert "x-powered-by" not in headers


@pytest.mark.asyncio
async def test_sqli_blocked_at_pipeline(
    async_client: httpx.AsyncClient, waf_url: str
):
    resp = await async_client.get(
        f"{waf_url}/vulnerabilities/sqli/",
        params={"id": "1' OR '1'='1", "Submit": "Submit"},
    )
    assert resp.status_code == 403
    data = resp.json()
    assert data.get("error") == "blocked"
    assert "id" in data


@pytest.mark.asyncio
async def test_xss_blocked_at_pipeline(
    async_client: httpx.AsyncClient, waf_url: str
):
    resp = await async_client.get(
        f"{waf_url}/vulnerabilities/xss_r/",
        params={"name": "<script>alert('xss')</script>"},
    )
    assert resp.status_code == 403
    data = resp.json()
    assert data.get("error") == "blocked"
    assert "id" in data


@pytest.mark.asyncio
async def test_path_traversal_blocked(
    async_client: httpx.AsyncClient, waf_url: str
):
    resp = await async_client.get(
        f"{waf_url}/vulnerabilities/fi/",
        params={"page": "../../etc/passwd"},
    )
    assert resp.status_code == 403
    data = resp.json()
    assert data.get("error") == "blocked"


@pytest.mark.asyncio
async def test_scanner_user_agent_blocked(
    async_client: httpx.AsyncClient, waf_url: str
):
    resp = await async_client.get(
        f"{waf_url}/",
        headers={"User-Agent": "sqlmap/1.5.2#stable"},
    )
    assert resp.status_code == 403
    data = resp.json()
    assert data.get("error") == "blocked"


@pytest.mark.asyncio
async def test_oversized_payload_rejected(
    async_client: httpx.AsyncClient, waf_url: str
):
    # Default MAX_BODY_BYTES is 1MB (1,048,576 bytes)
    oversized_body = b"A" * (1_048_576 + 1024)
    resp = await async_client.post(
        f"{waf_url}/login.php",
        content=oversized_body,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert resp.status_code == 413
    data = resp.json()
    assert data.get("error") == "payload too large"


@pytest.mark.asyncio
async def test_dashboard_ui_endpoint(
    async_client: httpx.AsyncClient, waf_url: str
):
    resp = await async_client.get(f"{waf_url}/__waf/dashboard")
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")
    assert "NGWAF" in resp.text
    assert "Security &amp; Threat Dashboard" in resp.text or "Security & Threat Dashboard" in resp.text


@pytest.mark.asyncio
async def test_dashboard_stats_api_endpoint(
    async_client: httpx.AsyncClient, waf_url: str
):
    resp = await async_client.get(f"{waf_url}/__waf/api/stats")
    assert resp.status_code == 200
    data = resp.json()
    assert "summary" in data
    assert "total_blocked" in data["summary"]
    assert "categories" in data
    assert "recent_attacks" in data
    assert isinstance(data["recent_attacks"], list)


@pytest.mark.asyncio
async def test_csrf_origin_validation(
    async_client: httpx.AsyncClient, waf_url: str
):
    # Cross-origin attack from unauthorized origin -> blocked
    resp_bad = await async_client.post(
        f"{waf_url}/login.php",
        data={"username": "admin", "password": "password", "Login": "Login"},
        headers={"Origin": "http://evil-attacker.com"},
    )
    assert resp_bad.status_code == 403
    assert resp_bad.json().get("error") == "origin not allowed"

    # Same-origin POST from localhost or 127.0.0.1 -> allowed through to DVWA
    for valid_origin in ["http://localhost:8080", "http://127.0.0.1:8080"]:
        resp_good = await async_client.post(
            f"{waf_url}/login.php",
            data={"username": "admin", "password": "password", "Login": "Login"},
            headers={"Origin": valid_origin},
        )
        assert resp_good.status_code != 403 or resp_good.json().get("error") != "origin not allowed"
