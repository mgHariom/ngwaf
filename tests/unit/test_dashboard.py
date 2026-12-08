import pytest
from dashboard import get_dashboard_stats
from logger import AuditLogger


@pytest.mark.asyncio
async def test_dashboard_stats_empty():
    stats = await get_dashboard_stats(None, None)
    assert stats["summary"]["total_blocked"] == 0
    assert stats["summary"]["active_bans"] == 0
    assert stats["categories"] == {}
    assert stats["recent_attacks"] == []


@pytest.mark.asyncio
async def test_logger_in_memory_metrics():
    # Instantiate logger with dummy URL (ES not started in unit test)
    logger = AuditLogger(es_url="http://dummy:9200")

    # Log several attacks across different categories and IPs
    await logger.log_block(
        request_id="req-1",
        client_ip="192.168.1.100",
        method="GET",
        url="/vulnerabilities/sqli/?id=1'%20OR%20'1'='1",
        rule_id="SQLI-LIBINJECTION",
        rule_category="sqli",
        module="semantic",
        payload_excerpt="1' OR '1'='1",
    )
    await logger.log_block(
        request_id="req-2",
        client_ip="192.168.1.100",
        method="GET",
        url="/vulnerabilities/sqli/?id=1'%20UNION%20SELECT",
        rule_id="SQLI-LIBINJECTION",
        rule_category="sqli",
        module="semantic",
        payload_excerpt="1' UNION SELECT",
    )
    await logger.log_block(
        request_id="req-3",
        client_ip="10.0.0.5",
        method="GET",
        url="/vulnerabilities/xss_r/?name=<script>alert(1)</script>",
        rule_id="XSS-LIBINJECTION",
        rule_category="xss",
        module="semantic",
        payload_excerpt="<script>alert(1)</script>",
    )
    await logger.log_block(
        request_id="req-4",
        client_ip="10.0.0.6",
        method="POST",
        url="/vulnerabilities/exec/?ip=127.0.0.1;cat%20/etc/passwd",
        rule_id="SIG-CMDI-001",
        rule_category="command_injection",
        module="signatures",
        payload_excerpt=";cat /etc/passwd",
    )

    # Check recent events order (newest first)
    recent = logger.get_recent_events(limit=10)
    assert len(recent) == 4
    assert recent[0]["waf.request_id"] == "req-4"
    assert recent[0]["rule.category"] == "command_injection"

    # Category filter
    sqli_events = logger.get_recent_events(limit=10, category="sqli")
    assert len(sqli_events) == 2
    assert all(e["rule.category"] == "sqli" for e in sqli_events)

    # Aggregated stats
    stats = await logger.get_aggregated_stats()
    assert stats["total_blocked"] == 4
    assert stats["categories"]["sqli"] == 2
    assert stats["categories"]["xss"] == 1
    assert stats["categories"]["command_injection"] == 1

    # Check top IPs
    ip_counts = {item["ip"]: item["count"] for item in stats["top_ips"]}
    assert ip_counts["192.168.1.100"] == 2
    assert ip_counts["10.0.0.5"] == 1

    # Dashboard endpoint format
    dash = await get_dashboard_stats(logger, None)
    assert dash["summary"]["total_blocked"] == 4
    assert dash["summary"]["threat_categories"] == 3
    assert len(dash["recent_attacks"]) == 4
    assert dash["recent_attacks"][0]["payload"] == ";cat /etc/passwd"
