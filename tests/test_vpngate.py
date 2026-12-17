import base64

import pytest

import vpngate
from vpngate import ConfigError, Node


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_config(**overrides):
    values = dict(
        vpngate_api="http://example.invalid/api",
        vpngate_mirror="https://example.invalid/mirror.json",
        worker_base="https://worker.example.com/check?sstp=vpn:vpn@",
        concurrency=4,
        check_timeout=5.0,
        deadline_s=60.0,
        http_timeout=5.0,
        max_check_nodes=0,
        public_dir="/tmp/public",
        template_html="/tmp/index.html",
        edge_hosts=("a.example.com:443", "b.example.com:443"),
        optimal_api="",
        nodes_url="https://owner.github.io/repo/nodes.txt",
        min_success_ratio=0.0,
        max_residential_per_country=8,
        max_datacenter_per_country=30,
        edge_per_node=2,
        allowed_countries=("HK", "JP", "SG", "US"),
        allowed_network_types=("residential", "mobile"),
        max_mobile_per_country=4,
        max_export_latency_ms=1500,
    )
    values.update(overrides)
    return vpngate.Config(**values)


# ---------------------------------------------------------------------------
# 配置归一化
# ---------------------------------------------------------------------------
def test_normalize_worker_full_url_kept():
    url = "https://abc.workers.dev/check?sstp=vpn:vpn@"
    assert vpngate.normalize_worker_base(url) == url


def test_normalize_worker_bare_host():
    assert (
        vpngate.normalize_worker_base("abc.workers.dev")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_missing_query():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev/check")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_incomplete_sstp_value():
    result = vpngate.normalize_worker_base("https://abc.workers.dev/check?sstp=")
    assert result.endswith("sstp=vpn:vpn@")


def test_normalize_worker_placeholder_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://你的域名/check?sstp=vpn:vpn@")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://YOUR_GITHUB_USERNAME.github.io")


def test_normalize_worker_query_without_path():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev?sstp=vpn:vpn@")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_empty_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("")


# ---------------------------------------------------------------------------
# 端点归一化（含 IPv6）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1.2.3.4:443", "1.2.3.4:443"),
        ("example.com", "example.com:443"),
        ("example.com:8443", "example.com:8443"),
        ("2001:db8::1", "[2001:db8::1]:443"),
        ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ("1.2.3.4:443#备注", "1.2.3.4:443"),
        ("1.2.3.4:99999", None),
        ("", None),
        ("bad host", None),
    ],
)
def test_normalize_endpoint(raw, expected):
    assert vpngate.normalize_endpoint(raw) == expected


def test_parse_edge_hosts_dedupes_and_skips_invalid():
    result = vpngate.parse_edge_hosts("a.com:443, a.com:443, b.com:8443, bad host")
    assert result == ["a.com:443", "b.com:8443"]


@pytest.mark.parametrize(
    "endpoint,expected",
    [
        ("a.example.com:443", ("a.example.com", 443)),
        ("a.example.com:8443", ("a.example.com", 8443)),
        ("[2001:db8::1]:8443", ("2001:db8::1", 8443)),
        ("onlyhost", ("onlyhost", 443)),
    ],
)
def test_split_host_port(endpoint, expected):
    assert vpngate.split_host_port(endpoint) == expected


# ---------------------------------------------------------------------------
# CSV / 镜像解析
# ---------------------------------------------------------------------------
HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def test_parse_csv_reads_header_and_skips_star_rows():
    tcp_config = b64("proto tcp\nremote 219.100.37.153 443\n")
    udp_config = b64("proto udp\nremote 219.100.37.154 1194\n")
    text = "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-153,219.100.37.153,123456,45,1000000,Japan,JP,10,100,100,100,2weeks,op,,{tcp_config}",
            "*",
            f"public-vpn-154,219.100.37.154,999,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp_config}",
            "#",
        ]
    )
    rows = vpngate.parse_csv(text)
    assert len(rows) == 2
    assert rows[0]["host"] == "public-vpn-153"
    assert rows[0]["country_short"] == "JP"
    assert rows[0]["ping"] == 45

    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-153.opengw.net"
    assert nodes[0].port == 443


def test_to_sstp_nodes_keeps_full_domain_and_skips_missing_proto():
    rows = [
        {
            "host": "public-vpn-9.vpngate.net",
            "ip": "1.1.1.1",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("remote 1.1.1.1 443\n"),
        },
        {
            "host": "public-vpn-10",
            "ip": "1.1.1.2",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("proto tcp\nremote 1.1.1.2 443\n"),
        },
    ]
    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-10.opengw.net"


def test_parse_mirror_json_reads_servers():
    data = [
        {
            "servers": [
                {
                    "hostname": "public-vpn-1",
                    "ip": "1.1.1.1",
                    "countrylong": "Japan",
                    "countryshort": "JP",
                    "ping": "12",
                    "score": "999",
                    "openvpn_configdata_base64": b64("proto tcp\nremote 1.1.1.1 443\n"),
                }
            ]
        },
        1700000000000,
    ]
    rows = vpngate.parse_mirror_json(data)
    assert len(rows) == 1
    assert rows[0]["ping"] == 12
    assert vpngate.to_sstp_nodes(rows)[0].port == 443


# ---------------------------------------------------------------------------
# 去重 / 排序 / 分类
# ---------------------------------------------------------------------------
def test_dedupe_and_prioritize():
    nodes = [
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=None, score=5),
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("b-alias.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=99, score=9),
        Node("c.opengw.net", 443, "1.1.1.3", "Japan", "JP", ping=20, score=3),
    ]
    unique = vpngate.dedupe_nodes(nodes)
    assert len(unique) == 3
    ordered = vpngate.prioritize(unique)
    assert [n.host for n in ordered] == ["c.opengw.net", "b.opengw.net", "a.opengw.net"]


def test_classify_prefers_positive_worker_and_provider_evidence():
    assert vpngate.classify_network("GOOGLE LLC", False) == "unknown"
    assert vpngate.classify_network("NTT EAST", True) == "datacenter"
    assert vpngate.classify_network("NTT DOCOMO", False) == "unknown"
    assert vpngate.classify_network("NTT DOCOMO", False, True) == "mobile"
    assert vpngate.classify_network("NTT DOCOMO", False, False) == "unknown"
    assert vpngate.classify_network("T-MOBILE", None) == "unknown"
    assert vpngate.classify_network("KDDI CORPORATION", None) == "unknown"
    assert vpngate.classify_network("SOFTBANK CORP", None) == "unknown"
    assert vpngate.classify_network("SoftBank Mobile Corp.", None) == "unknown"
    assert vpngate.classify_network("SoftBank Mobile Corp.", False, False) == "unknown"
    assert vpngate.classify_network("NTT EAST", False, None, "isp", "isp") == "residential"
    assert vpngate.classify_network("NTT EAST", False, None, "isp", "business") == "unknown"
    assert vpngate.classify_network("Generic ISP", False, None, "isp", "isp") == "unknown"
    assert vpngate.classify_network("Google LLC", False, None, "hosting", "business") == "datacenter"
    assert vpngate.classify_network("", None) == "unknown"


def test_classify_falls_back_to_org_keywords_only_for_fixed_broadband_or_hosting():
    assert vpngate.classify_network("Google LLC", None) == "datacenter"
    assert vpngate.classify_network("NTT EAST", None) == "residential"
    assert vpngate.classify_network("NTT DOCOMO", None) == "unknown"
    assert vpngate.classify_network(
        "Sony Network Communications Inc. NTT EAST", False, None, "isp", "isp"
    ) == "residential"
    assert vpngate.classify_network(
        "Open Computer Network NTT DOCOMO BUSINESS", False, None, "isp", "isp"
    ) == "unknown"
    assert vpngate.classify_network(None, None) == "unknown"


def test_classify_normalizes_worker_boolean_strings_and_numbers():
    assert vpngate.classify_network("GOOGLE LLC", "false") == "unknown"
    assert vpngate.classify_network("NTT EAST", "true") == "datacenter"
    assert vpngate.classify_network("GOOGLE LLC", "0") == "unknown"
    assert vpngate.classify_network("NTT EAST", 1) == "datacenter"
    assert vpngate.classify_network("Google LLC", "unknown") == "datacenter"
    assert vpngate.classify_network("NTT DOCOMO", "false", "true") == "mobile"
    assert vpngate.classify_network("NTT DOCOMO", "false", "false") == "unknown"


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sample_data():
    return {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "residential": 2,
                "datacenter": 1,
                "unknown": 0,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30},
                    {"host": "b.opengw.net", "port": 443, "residential": "residential", "latency_ms": 50},
                    {"host": "c.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 10},
                ],
            }
        }
    }


def test_build_nodes_text_filters_country_type_latency_caps_and_uses_two_relays():
    data = {
        "countries": {
            "JP": {
                "code": "JP", "name": "Japan", "count": 7,
                "nodes": [
                    {"host": "jp-res-1", "port": 443, "network_type": "residential", "residential": "residential",
                     "latency_ms": 250, "exit": {"country_code": "JP"}},
                    {"host": "jp-res-2", "port": 443, "network_type": "residential", "residential": "residential",
                     "latency_ms": 1500, "exit": {"country_code": "JP"}},
                    {"host": "jp-mobile", "port": 443, "network_type": "mobile", "residential": "mobile",
                     "latency_ms": 700, "exit": {"country_code": "JP"}},
                    {"host": "jp-slow", "port": 443, "network_type": "residential", "residential": "residential",
                     "latency_ms": 1501, "exit": {"country_code": "JP"}},
                    {"host": "jp-dc", "port": 443, "network_type": "datacenter", "residential": "datacenter",
                     "latency_ms": 20, "exit": {"country_code": "JP"}},
                    {"host": "jp-unknown", "port": 443, "network_type": "unknown", "residential": "unknown",
                     "latency_ms": 30, "exit": {"country_code": "JP"}},
                    {"host": "jp-no-exit", "port": 443, "network_type": "residential", "residential": "residential",
                     "latency_ms": 30},
                    {"host": "jp-nan", "port": 443, "network_type": "residential", "residential": "residential",
                     "latency_ms": float("nan"), "exit": {"country_code": "JP"}},
                    {"host": "jp-negative", "port": 443, "network_type": "residential", "residential": "residential",
                     "latency_ms": -1, "exit": {"country_code": "JP"}},
                ],
            },
            "HK": {
                "code": "HK", "name": "Hong Kong", "count": 1,
                "nodes": [
                    {"host": "hk-mobile", "port": 443, "network_type": "mobile", "residential": "mobile",
                     "latency_ms": 100, "exit": {"country_code": "HK"}},
                ],
            },
            "CA": {
                "code": "CA", "name": "Canada", "count": 1,
                "nodes": [
                    {"host": "ca-res", "port": 443, "network_type": "residential", "residential": "residential",
                     "latency_ms": 100, "exit": {"country_code": "CA"}},
                ],
            },
        }
    }
    cfg = make_config(
        max_residential_per_country=2,
        max_mobile_per_country=1,
        edge_per_node=2,
        max_export_latency_ms=1500,
    )
    edges = ["e1.example.com:443", "e2.example.com:8443", "e3.example.com:443"]
    lines = vpngate.build_nodes_text(data, edges, cfg).strip().splitlines()

    assert len(lines) == 8
    joined = "\n".join(lines)
    assert "jp-res-1:443" in joined
    assert "jp-mobile:443" in joined
    assert "hk-mobile:443" in joined
    assert "jp-res-2:443" in joined
    assert "jp-slow:443" not in joined
    assert "jp-dc:443" not in joined
    assert "jp-unknown:443" not in joined
    assert "jp-no-exit:443" not in joined
    assert "jp-nan:443" not in joined
    assert "jp-negative:443" not in joined
    assert "ca-res:443" not in joined

    by_link = {}
    for line in lines:
        entry, rest = line.split("#", 1)
        _remark, link = rest.split("$", 1)
        by_link.setdefault(link, []).append(entry)
    assert len(by_link) == 4
    assert all(len(entries) == 2 for entries in by_link.values())
    assert all(len({entry.split(":")[0] for entry in entries}) == 2 for entries in by_link.values())


def test_build_nodes_text_sanitizes_remark_and_dedupes_links():
    data = {"countries": {"JP": {"code": "JP", "name": "Bad#Name$X", "count": 2, "nodes": [
        {"host": "a.opengw.net", "port": 443, "network_type": "residential", "residential": "residential",
         "latency_ms": 5, "exit": {"country_code": "JP"}},
        {"host": "a.opengw.net", "port": 443, "network_type": "residential", "residential": "residential",
         "latency_ms": 5, "exit": {"country_code": "JP"}},
    ]}}}
    cfg = make_config(allowed_countries=("JP",))
    text = vpngate.build_nodes_text(
        data, ["edge1.example.com:443", "edge2.example.com:8443"], cfg
    )
    lines = text.strip().splitlines()
    assert len(lines) == 2
    assert len({line.split("$", 1)[1] for line in lines}) == 1
    for line in lines:
        remark = line.split("#", 1)[1].split("$", 1)[0]
        assert "#" not in remark and "$" not in remark


def test_build_nodes_text_requires_two_distinct_relay_hosts():
    data = {"countries": {"JP": {"code": "JP", "name": "Japan", "count": 1, "nodes": [
        {"host": "a.opengw.net", "port": 443, "network_type": "residential", "residential": "residential",
         "latency_ms": 5, "exit": {"country_code": "JP"}},
    ]}}}
    with pytest.raises(vpngate.ConfigError, match="不同反代域名"):
        vpngate.build_nodes_text(
            data,
            ["relay.example.com:443", "relay.example.com:8443"],
            make_config(edge_per_node=2),
        )


def test_check_once_preserves_nonfatal_iplocate_warning():
    class FakeResponse:
        status_code = 200

        @staticmethod
        def json():
            return {
                "success": True,
                "responseTime": 85,
                "colo": "NRT",
                "lookupWarning": "IPLocate API 返回 429（额度/速率限制）；代理连接和出口 IP 已确认。",
                "exit": {
                    "ip": "203.0.113.10",
                    "country": "Japan",
                    "country_code": "JP",
                    "asn": {"asn": 2516, "org": "NTT"},
                    "is_datacenter": False,
                    "is_mobile": True,
                },
            }

    class FakeSession:
        @staticmethod
        def get(url, timeout):
            assert "a.opengw.net%3A443" in url
            assert timeout == 5.0
            return FakeResponse()

    node = Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP")
    result = vpngate._check_once(
        node, FakeSession(), "https://w.example/check?sstp=vpn:vpn@", 5.0
    )
    assert result["success"] is True
    assert result["network_type"] == "mobile"
    assert result["exit"]["is_mobile"] is True
    assert "429" in result["lookup_warning"]


def test_check_one_retries_and_recovers(monkeypatch):
    calls = {"count": 0}
    node = Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP")

    def fake_once(*args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            return {"success": False, "error": "timeout"}
        return {"success": True, "latency_ms": 80}

    monkeypatch.setattr(vpngate, "_check_once", fake_once)
    res = vpngate.check_one(node, None, "https://w.example/check?sstp=vpn:vpn@", 5.0, retries=1, retry_delay=0.0)
    assert res["success"] is True
    assert calls["count"] == 2


def test_resolve_edge_hosts_fails_closed_when_all_probes_fail(monkeypatch):
    cfg = make_config()
    monkeypatch.setattr(vpngate, "fetch_optimal_endpoints", lambda *_: [])
    monkeypatch.setattr(vpngate, "probe_edge_hosts", lambda *_: [])
    with pytest.raises(ConfigError, match="全部优选反代探活失败"):
        vpngate.resolve_edge_hosts(cfg, None)


def test_resolve_edge_hosts_rejects_disabled_probe_for_public_worker(monkeypatch):
    cfg = make_config(probe_edges=False)
    monkeypatch.setattr(vpngate, "fetch_optimal_endpoints", lambda *_: [])
    with pytest.raises(ConfigError, match="必须启用 PROBE_EDGES=1"):
        vpngate.resolve_edge_hosts(cfg, None)


def test_build_nodes_text_rejects_empty_or_out_of_scope_country_allowlist():
    with pytest.raises(ConfigError, match="国家白名单为空"):
        vpngate.build_nodes_text({"countries": {}}, ["e1.example.com:443", "e2.example.com:443"],
                                 make_config(allowed_countries=()))
    with pytest.raises(ConfigError, match="国家白名单为空"):
        vpngate.build_nodes_text({"countries": {}}, ["e1.example.com:443", "e2.example.com:443"],
                                 make_config(allowed_countries=("CA",)))


def test_write_outputs_preserves_previous_subscription_when_filter_is_empty(tmp_path):
    public_dir = tmp_path / "public"
    public_dir.mkdir()
    old_nodes = public_dir / "nodes.txt"
    old_nodes.write_text("OLD-SUBSCRIPTION\n", encoding="utf-8")
    cfg = make_config(public_dir=str(public_dir), template_html=str(tmp_path / "missing.html"))
    data = {"stats": {}, "countries": {}}
    with pytest.raises(ConfigError, match="没有合格节点"):
        vpngate.write_outputs(data, cfg, ["e1.example.com:443", "e2.example.com:443"])
    assert old_nodes.read_text(encoding="utf-8") == "OLD-SUBSCRIPTION\n"


def test_probe_edge_hosts_sorts_and_interleaves(monkeypatch):
    mapping = {
        "slow.443:443": ("slow.443:443", 443, True, 300),
        "fast.443:443": ("fast.443:443", 443, True, 40),
        "dead.443:443": ("dead.443:443", 443, False, None),
        "fast.8443:8443": ("fast.8443:8443", 8443, True, 50),
        "slow.8443:8443": ("slow.8443:8443", 8443, True, 200),
    }
    monkeypatch.setattr(vpngate, "probe_one_edge", lambda ep, timeout: mapping[ep])
    result = vpngate.probe_edge_hosts(list(mapping.keys()), 2.0)
    assert result == ["fast.443:443", "fast.8443:8443", "slow.443:443", "slow.8443:8443"]


def test_probe_one_edge_validates_cf_trace_and_rejects_403(monkeypatch):
    class FakeSock:
        def __init__(self, payload: bytes):
            self._payload = payload
            self._sent = b""
            self._done = False

        def settimeout(self, _):
            pass

        def sendall(self, data: bytes):
            self._sent += data

        def recv(self, _):
            if self._done:
                return b""
            self._done = True
            return self._payload

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    sent_hosts = []

    def make_conn(payload: bytes):
        def _conn(addr, timeout=None):
            sock = FakeSock(payload)
            orig_sendall = sock.sendall

            def capture(data: bytes):
                orig_sendall(data)
                sent_hosts.append((addr, data.decode("ascii", "ignore")))

            sock.sendall = capture
            return sock

        return _conn

    monkeypatch.setattr(vpngate.socket, "create_connection", make_conn(b"HTTP/1.1 200 OK\r\nserver: cloudflare\r\n\r\nh=1\ncolo=NRT\n"))
    ep, port, ok, ms = vpngate.probe_one_edge("104.16.132.229:80", 2.0)
    assert ok is True and port == 80 and ms is not None
    assert "Host: cloudflare.com" in sent_hosts[-1][1]

    monkeypatch.setattr(vpngate.socket, "create_connection", make_conn(b"HTTP/1.1 403 Forbidden\r\nserver: cloudflare\r\ncf-ray: abc\r\n\r\nblocked"))
    _, _, ok_403, _ = vpngate.probe_one_edge("blocked.example.com:80", 2.0)
    assert ok_403 is False
    assert "Host: blocked.example.com" in sent_hosts[-1][1]

    monkeypatch.setattr(
        vpngate.socket,
        "create_connection",
        make_conn(b"HTTP/1.1 403 Forbidden\r\nserver: cloudflare\r\ncf-ray: abc\r\n\r\ncolo=NRT\n"),
    )
    _, _, ok_403_with_trace, _ = vpngate.probe_one_edge("blocked-trace.example.com:80", 2.0)
    assert ok_403_with_trace is False


def test_build_nodes_text_requires_edge_pool():
    with pytest.raises(ConfigError):
        vpngate.build_nodes_text(sample_data(), [], make_config())


def test_build_outputs_stats_and_country_grouping():
    results = [
        {"host": "a.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 40, "worker_error": False},
        {"host": "b.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "datacenter", "latency_ms": 10, "worker_error": False},
        {"host": "c.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "network_type": "mobile", "residential": "mobile", "latency_ms": 70, "worker_error": False},
        {"host": "d.opengw.net", "port": 443, "success": False, "country": "Japan", "country_code": "JP",
         "residential": "unknown", "latency_ms": None, "worker_error": True},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=10,
        sstp_count=8,
        source="vpngate.net/api/iphone",
        worker_host="worker.example.com",
        duration_s=12.34,
        timed_out=0,
    )
    assert data["schema_version"] == vpngate.SCHEMA_VERSION
    assert data["stats"]["success"] == 3
    assert data["stats"]["failed"] == 1
    assert data["stats"]["worker_errors"] == 1
    assert data["stats"]["success_ratio"] == round(3 / 4, 4)
    assert data["stats"]["countries"] == 1
    assert data["stats"]["residential_est"] == 1
    assert data["stats"]["mobile_est"] == 1
    assert data["stats"]["datacenter_est"] == 1
    group = data["countries"]["JP"]
    assert group["count"] == 3
    assert group["residential"] == 1
    assert group["mobile"] == 1
    assert group["datacenter"] == 1
    assert group["nodes"][0]["host"] == "a.opengw.net"
    assert "available" not in data


def test_build_outputs_groups_by_worker_exit_country_and_preserves_source_country():
    results = [
        {
            "host": "vpn.opengw.net",
            "port": 443,
            "success": True,
            "country": "Japan",
            "country_code": "JP",
            "residential": "residential",
            "latency_ms": 80,
            "worker_error": False,
            "exit": {"country": "United States", "country_code": "us", "ip": "198.51.100.10"},
        }
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=1,
        sstp_count=1,
        source="vpngate.net/api/iphone",
        worker_host="worker.example.com",
        duration_s=1.0,
        timed_out=0,
    )

    assert list(data["countries"]) == ["US"]
    node = data["countries"]["US"]["nodes"][0]
    assert node["country"] == "United States"
    assert node["country_code"] == "US"
    assert node["vpngate_country"] == "Japan"
    assert node["vpngate_country_code"] == "JP"


def test_summarize_failure_reasons_groups_worker_and_node_failures():
    results = [
        {"success": False, "rate_limited": True, "worker_error": True, "error": "HTTP 429"},
        {"success": False, "worker_error": True, "error": "ConnectTimeout: timed out"},
        {"success": False, "worker_error": False, "error": "sstp handshake timeout"},
        {"success": False, "worker_error": False, "error": "read timed out"},
        {"success": True, "error": None},
    ]
    assert vpngate.summarize_failure_reasons(results) == {
        "handshake_failure": 1,
        "HTTP 429": 1,
        "ConnectTimeout": 1,
        "timeout": 1,
    }


def test_summarize_lookup_warnings_groups_429_key_and_http_errors():
    results = [
        {"success": True, "lookup_warning": "IPLocate API 返回 429（额度限制）"},
        {"success": True, "lookup_warning": "IPLOCATE_API_KEY 未配置"},
        {"success": True, "lookup_warning": "IPLocate API HTTP 503：upstream error"},
        {"success": True, "lookup_warning": "IPLocate API 返回 429（额度限制）"},
        {"success": True},
    ]
    assert vpngate.summarize_lookup_warnings(results) == {
        "IPLocate 429/quota": 2,
        "IPLocate API key missing": 1,
        "IPLocate HTTP 503": 1,
    }


def test_enforce_min_success_ratio_allows_observed_run():
    ratio = vpngate.enforce_min_success_ratio(83, 300, 0.10)
    assert ratio == pytest.approx(83 / 300)


def test_enforce_min_success_ratio_rejects_low_quality_run():
    with pytest.raises(SystemExit) as excinfo:
        vpngate.enforce_min_success_ratio(9, 100, 0.10)
    assert excinfo.value.code == 2


def test_config_rejects_empty_or_out_of_scope_country_allowlist(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "worker.invalid")
    monkeypatch.setenv("ALLOWED_COUNTRIES", "")
    with pytest.raises(ConfigError, match="ALLOWED_COUNTRIES"):
        vpngate.Config.load()

    monkeypatch.setenv("ALLOWED_COUNTRIES", "CA")
    with pytest.raises(ConfigError, match="ALLOWED_COUNTRIES"):
        vpngate.Config.load()


def test_config_rejects_datacenter_or_unknown_export_types(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "worker.invalid")
    monkeypatch.setenv("ALLOWED_NETWORK_TYPES", "residential,datacenter")
    with pytest.raises(ConfigError, match="ALLOWED_NETWORK_TYPES"):
        vpngate.Config.load()


def test_config_defaults_export_latency_to_owner_hard_limit(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "worker.invalid")
    monkeypatch.delenv("MAX_EXPORT_LATENCY_MS", raising=False)
    assert vpngate.Config.load().max_export_latency_ms == 1500


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("MAX_EXPORT_LATENCY_MS", "0"),
        ("MAX_EXPORT_LATENCY_MS", "1501"),
        ("MAX_EXPORT_LATENCY_MS", "5000"),
        ("MAX_RESIDENTIAL_PER_COUNTRY", "0"),
        ("MAX_RESIDENTIAL_PER_COUNTRY", "9"),
        ("MAX_MOBILE_PER_COUNTRY", "0"),
        ("MAX_MOBILE_PER_COUNTRY", "5"),
        ("EDGE_PER_NODE", "1"),
        ("EDGE_PER_NODE", "3"),
    ],
)
def test_config_rejects_owner_policy_bypasses(monkeypatch, name, value):
    monkeypatch.setenv("CHECK_WORKER", "worker.invalid")
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError):
        vpngate.Config.load()


@pytest.mark.parametrize(
    "overrides",
    [
        {"max_export_latency_ms": 0},
        {"max_export_latency_ms": 1501},
        {"max_residential_per_country": 0},
        {"max_residential_per_country": 9},
        {"max_mobile_per_country": 0},
        {"max_mobile_per_country": 5},
        {"edge_per_node": 1},
        {"edge_per_node": 3},
    ],
)
def test_direct_config_construction_cannot_bypass_owner_policy(overrides):
    with pytest.raises(ConfigError):
        make_config(**overrides)


def test_config_defaults_min_success_ratio_to_ten_percent(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "gate-checker.workers.dev")
    monkeypatch.delenv("MIN_SUCCESS_RATIO", raising=False)
    cfg = vpngate.Config.load()
    assert cfg.min_success_ratio == pytest.approx(0.10)


def test_config_defaults_to_measured_low_request_profile(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "gate-checker.workers.dev")
    for name in ("CHECK_CONCURRENCY", "CHECK_RETRIES", "MAX_CHECK_NODES"):
        monkeypatch.delenv(name, raising=False)
    cfg = vpngate.Config.load()
    assert cfg.concurrency == 4
    assert cfg.check_retries == 0
    assert cfg.max_check_nodes == 0
    assert cfg.max_export_latency_ms == 1500
    assert cfg.max_residential_per_country == 8
    assert cfg.max_mobile_per_country == 4
    assert cfg.edge_per_node == 2


def test_config_rejects_min_success_ratio_above_one(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "gate-checker.workers.dev")
    monkeypatch.setenv("MIN_SUCCESS_RATIO", "1.01")
    with pytest.raises(ConfigError, match="MIN_SUCCESS_RATIO"):
        vpngate.Config.load()


def test_build_outputs_ignores_invalid_worker_exit_country_code():
    results = [
        {
            "host": "vpn.opengw.net",
            "port": 443,
            "success": True,
            "country": "Japan",
            "country_code": "JP",
            "residential": "residential",
            "latency_ms": 80,
            "worker_error": False,
            "exit": {"country": "Unknown", "country_code": "JPN"},
        }
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=1,
        sstp_count=1,
        source="vpngate.net/api/iphone",
        worker_host="worker.example.com",
        duration_s=1.0,
        timed_out=0,
    )
    assert list(data["countries"]) == ["JP"]
    node = data["countries"]["JP"]["nodes"][0]
    assert node["country"] == "Japan"
    assert "vpngate_country" not in node


def test_atomic_write_text(tmp_path):
    target = tmp_path / "out" / "nodes.txt"
    vpngate.atomic_write_text(str(target), "line1\nline2\n")
    assert target.read_text(encoding="utf-8") == "line1\nline2\n"
    assert list(target.parent.glob("*.tmp-*")) == []


def test_build_exit_diagnostics_reports_thresholds_and_provider_evidence():
    results = [
        {
            "success": True,
            "network_type": "residential",
            "latency_ms": 1400,
            "exit": {
                "ip": "203.0.113.10",
                "country_code": "HK",
                "company_name": "JCOM Co., Ltd.",
                "asn_org": "JCOM Co., Ltd.",
                "company_type": "isp",
                "asn_type": "isp",
                "is_mobile": False,
                "is_datacenter": False,
            },
        },
        {
            "success": True,
            "network_type": "unknown",
            "latency_ms": 1800,
            "exit": {
                "ip": "198.51.100.20",
                "country_code": "JP",
                "company_name": "So-net Service",
                "asn_org": "NTT DOCOMO Business",
                "company_type": "isp",
                "asn_type": "isp",
                "is_mobile": None,
                "is_datacenter": False,
            },
        },
        {
            "success": True,
            "network_type": "unknown",
            "latency_ms": 2400,
            "exit": {
                "ip": "198.51.100.20",
                "country_code": "JP",
                "company_name": "So-net Service",
                "asn_org": "NTT DOCOMO Business",
                "company_type": "isp",
                "asn_type": "isp",
                "is_mobile": None,
                "is_datacenter": False,
            },
        },
        {
            "success": True,
            "network_type": "mobile",
            "latency_ms": 2501,
            "exit": {
                "ip": "198.51.100.21",
                "country_code": "JP",
                "company_name": "NTT DOCOMO,INC.",
                "asn_org": "NTT DOCOMO",
                "company_type": "isp",
                "asn_type": "isp",
                "is_mobile": True,
                "is_datacenter": False,
            },
        },
        {
            "success": True,
            "network_type": "residential",
            "latency_ms": 500,
            "exit": {
                "ip": "192.0.2.30",
                "country_code": "KR",
                "company_name": "Korea ISP",
                "asn_org": "Korea ISP",
            },
        },
        {"success": False, "network_type": "unknown", "latency_ms": None, "exit": None},
    ]

    report = vpngate.build_exit_diagnostics(results)

    assert report["mode"] == "diagnostic_only"
    assert report["thresholds_ms"] == [1500, 2000, 2500]
    assert report["export_policy"]["hard_max_latency_ms"] == 1500
    assert report["export_policy"]["latency_relaxation"] == "NOT_AUTHORIZED"
    assert report["overall"]["target_country_success_nodes"] == 4
    assert report["overall"]["target_country_unique_exit_ips"] == 3
    assert report["target_country_summary"]["JP"]["network_types"]["unknown"] == 2
    assert report["threshold_counts"]["1500"]["HK"]["residential"]["nodes"] == 1
    assert report["threshold_counts"]["1500"]["JP"]["unknown"]["nodes"] == 0
    assert report["threshold_counts"]["2000"]["JP"]["unknown"]["nodes"] == 1
    assert report["threshold_counts"]["2500"]["JP"]["unknown"]["nodes"] == 2
    assert report["threshold_counts"]["2500"]["JP"]["unknown"]["unique_exit_ips"] == 1
    assert any(
        item["company_name"] == "So-net Service"
        and item["asn_org"] == "NTT DOCOMO Business"
        for item in report["organizations"]
    )
    assert any(
        item["flag"] == "mobile_keyword_not_reflected_in_classification"
        and item["asn_org"] == "NTT DOCOMO Business"
        for item in report["review_flags"]
    )


def test_build_ip_api_targets_deduplicates_only_public_target_country_ips():
    results = [
        {
            "success": True,
            "network_type": "unknown",
            "latency_ms": 1300,
            "exit": {
                "ip": "8.8.8.8",
                "country_code": "JP",
                "company_name": "Example ISP",
                "asn_org": "Example ASN",
                "is_mobile": None,
                "is_datacenter": False,
            },
        },
        {
            "success": True,
            "network_type": "unknown",
            "latency_ms": 1100,
            "exit": {
                "ip": "8.8.8.8",
                "country_code": "JP",
                "company_name": "Example ISP",
                "asn_org": "Example ASN",
                "is_mobile": None,
                "is_datacenter": False,
            },
        },
        {
            "success": True,
            "network_type": "unknown",
            "latency_ms": 900,
            "exit": {"ip": "1.1.1.1", "country_code": "SG"},
        },
        {
            "success": True,
            "network_type": "unknown",
            "latency_ms": 800,
            "exit": {"ip": "192.0.2.1", "country_code": "US"},
        },
        {
            "success": True,
            "network_type": "unknown",
            "latency_ms": 700,
            "exit": {"ip": "9.9.9.9", "country_code": "KR"},
        },
        {"success": False, "exit": {"ip": "4.4.4.4", "country_code": "JP"}},
    ]

    targets = vpngate.build_ip_api_targets(results)

    assert [item["query"] for item in targets] == ["1.1.1.1", "8.8.8.8"]
    assert targets[1]["sample_latency_ms"] == 1100
    assert targets[1]["iplocate_network_type"] == "unknown"
    assert targets[1]["iplocate_country_code"] == "JP"


def test_write_ip_api_targets_creates_separate_diagnostic_file(tmp_path):
    results = [
        {
            "success": True,
            "network_type": "unknown",
            "latency_ms": 1000,
            "exit": {"ip": "8.8.8.8", "country_code": "JP"},
        }
    ]

    path, count = vpngate.write_ip_api_targets(results, str(tmp_path / "diagnostics"))

    document = __import__("json").loads(
        (tmp_path / "diagnostics" / "ip-api-targets.json").read_text(encoding="utf-8")
    )
    assert count == 1
    assert path.endswith("ip-api-targets.json")
    assert document["mode"] == "diagnostic_only"
    assert document["targets"][0]["query"] == "8.8.8.8"


def test_write_exit_diagnostics_creates_json_and_markdown_without_public_files(tmp_path):
    report = vpngate.build_exit_diagnostics([])
    json_path, markdown_path = vpngate.write_exit_diagnostics(
        report, str(tmp_path / "diagnostics")
    )

    assert (tmp_path / "diagnostics" / "exit-diagnostics.json").exists()
    assert (tmp_path / "diagnostics" / "exit-diagnostics.md").exists()
    assert "1,500 ms (unchanged)" in open(markdown_path, encoding="utf-8").read()
    assert not (tmp_path / "public").exists()
    assert json_path.endswith("exit-diagnostics.json")


def test_check_all_returns_results_in_input_priority_order(monkeypatch):
    import time

    nodes = [
        Node("first.opengw.net", 443, "203.0.113.1", "Japan", "JP", ping=10, score=1000),
        Node("second.opengw.net", 443, "203.0.113.2", "Japan", "JP", ping=20, score=900),
        Node("third.opengw.net", 443, "203.0.113.3", "Japan", "JP", ping=30, score=800),
    ]
    delays = {"first.opengw.net": 0.04, "second.opengw.net": 0.02, "third.opengw.net": 0.0}

    def delayed_check(node, *args, **kwargs):
        time.sleep(delays[node.host])
        result = node.to_dict()
        result.update({"success": True, "status": "success"})
        return result

    monkeypatch.setattr(vpngate, "check_one", delayed_check)
    results, timed_out = vpngate.check_all(
        nodes,
        session=None,
        cfg=make_config(concurrency=3, deadline_s=2.0),
    )

    assert timed_out == 0
    assert [item["host"] for item in results] == [node.host for node in nodes]
