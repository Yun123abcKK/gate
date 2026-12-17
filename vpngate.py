#!/usr/bin/env python3
"""VPN Gate SSTP 节点检测与优选入口流水线（模板仓库）。

流程:
  1. 多源合并抓取 VPN Gate 原始节点（官方 API + 活跃 GitHub 镜像合并，扩大候选池）
  2. 只保留带 TCP 入口的 SSTP 节点（VPN Gate 的 TCP 端口即 SSTP 端口）
  3. (host, port) + (ip, port) 双重去重 → 按 Ping/Score 预排序 → 按上限截断（保护 Worker 免费额度）
  4. 并发调用检测 Worker（仅对瞬态超时重试，遇 HTTP 429 自动熔断）
  5. 合并静态多端口三网优选域名与优选 API 端点，并发执行真 Cloudflare 探活（不消耗 Worker 额度）
  6. 住宅与低延迟出口分配多条不同主机的活跃优选入口轮换，生成 public/data.json + index.html + nodes.txt

配置全部来自环境变量。模板仓库约定：用户只需在仓库里配置 Secret `DOMAIN`，
工作流会拼出检测地址；本地运行时可以直接设置 CHECK_WORKER。
"""

from __future__ import annotations

import base64
import csv
import io
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA_VERSION = 1

# Cloudflare Workers 免费版每日请求额度（仅用于日志占比提示）
CF_FREE_DAILY_REQUESTS = 100_000

# VPN Gate 没有 HTTPS 接口，官方 API 只提供 HTTP。
DEFAULT_VPNGATE_API = "http://www.vpngate.net/api/iphone/"
DEFAULT_VPNGATE_MIRROR = (
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json"
)
DEFAULT_VPNGATE_EXTRA_MIRRORS = (
    "https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
)
DEFAULT_OPTIMAL_API = ""

# 占位符检测：命中任意一个就认为用户还没配置
PLACEHOLDER_MARKERS = ("你的", "YOUR_", "YOUR-", "example.com", "yourdomain")

# 20 个三网优选域名（443）+ 10 个高稳 8443 端口变体；运行前由 Runner 直接做真 CF 探活过滤（零 Worker 额度）
DEFAULT_EDGE_HOSTS = [
    # 443 优选域名（20 个三网优化核心池）
    "mfa.gov.ua:443",
    "saas.sin.fan:443",
    "store.ubi.com:443",
    "openai.com:443",
    "cf.0sm.com:443",
    "www.shopify.com:443",
    "cf.877774.xyz:443",
    "cdns.doon.eu.org:443",
    "cdn.664667.xyz:443",
    "www.nexusmods.com:443",
    "cf.090227.xyz:443",
    "cloudflare.182682.xyz:443",
    "cf.licdn.top:443",
    "freeyx.cloudflare88.eu.org:443",
    "bestcf.onecf.eu.org:443",
    "icook.tw:443",
    "www.visa.com.sg:443",
    "www.csgo.com:443",
    "ip.sb:443",
    "www.cloudflare-cn.com:443",
    # 8443 优选域名（与 443 交替分配，降低单端口拥堵与封锁风险）
    "saas.sin.fan:8443",
    "cf.090227.xyz:8443",
    "cloudflare.182682.xyz:8443",
    "cf.877774.xyz:8443",
    "cf.0sm.com:8443",
    "openai.com:8443",
    "www.shopify.com:8443",
    "www.visa.com.sg:8443",
    "icook.tw:8443",
    "ip.sb:8443",
]

NON_TLS_PORTS = {80, 8080, 8880, 2052, 2082, 2086, 2095}

# 明确属于永久性失败或限流的特征：命中则不再重试，避免白耗 Cloudflare Worker 额度
NON_RETRYABLE_ERROR_MARKERS = (
    "http 400",
    "http 401",
    "http 403",
    "http 404",
    "http 429",
    "too many requests",
    "quota",
    "refused",
    "econnrefused",
    "nxdomain",
    "enotfound",
    "no such host",
    "invalid",
    "unauthorized",
    "auth failed",
)

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB",
]

RESIDENTIAL_ORG_KEYWORDS = [
    # Fixed-line / home-broadband providers; ambiguous nationwide telcos are excluded.
    "NTT EAST", "NTT WEST", "NTT BROADBAND", "J:COM", "JCOM", "OCN", "BIGLOBE", "IIJ",
    "COMCAST", "XFINITY", "CHARTER COMMUNICATIONS", "SPECTRUM", "COX COMMUNICATIONS",
    "FRONTIER COMMUNICATIONS", "CENTURYLINK", "LUMEN",
    "HKBN", "HONG KONG BROADBAND", "PCCW", "HKT", "HGC",
    "MYREPUBLIC", "VIEWQWEST", "SINGTEL BROADBAND", "STARHUB BROADBAND",
]

MOBILE_ORG_KEYWORDS = [
    "NTT DOCOMO", "DOCOMO", "SOFTBANK MOBILE", "KDDI MOBILE",
    "RAKUTEN MOBILE", "SINGTEL MOBILE",
    "STARHUB MOBILE", "M1 LIMITED", "CHINA MOBILE", "CHINA UNICOM",
    "CHINA TELECOM", "T-MOBILE", "VERIZON WIRELESS", "AT&T MOBILITY",
    "ATT MOBILITY", "ROGERS WIRELESS", "BELL MOBILITY", "TELUS MOBILITY",
    "VODAFONE MOBILE", "ORANGE MOBILE", "TELEFONICA MOVILES", "O2 UK",
    "EE LIMITED", "THREE UK", "HUTCHISON 3G", "CRICKET WIRELESS",
    "METROPCS", "US CELLULAR", "JIO", "AIRTEL",
]

EXPORT_COUNTRY_ALLOWLIST = frozenset({"HK", "JP", "SG", "US"})
EXPORT_NETWORK_ALLOWLIST = frozenset({"residential", "mobile"})

# Owner-approved hard limits, enforced in config and export code.
OWNER_MAX_EXPORT_LATENCY_MS = 1500
OWNER_MAX_RESIDENTIAL_PER_COUNTRY = 8
OWNER_MAX_MOBILE_PER_COUNTRY = 4
OWNER_RELAY_COPIES_PER_EXIT = 2

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
}

_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6|tcp-client)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)


# ---------------------------------------------------------------------------
# 日志与错误
# ---------------------------------------------------------------------------
_section: str | None = None


def log(section: str, msg: str = "") -> None:
    global _section
    if section != _section:
        print(f"========== {section} ==========")
        _section = section
    if msg:
        print(msg, flush=True)


class ConfigError(Exception):
    """配置缺失或非法；main 会把它转成可读的失败信息。"""


def die(section: str, msg: str, code: int = 2) -> None:
    log(section, f"[失败] {msg}")
    raise SystemExit(code)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是整数，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是数字，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _is_ip_literal(host: str) -> bool:
    if ":" in host:
        return True
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))


def normalize_worker_base(raw: str) -> str:
    """把 CHECK_WORKER / DOMAIN 归一化成以 `sstp=vpn:vpn@` 结尾的检测地址前缀。

    允许的写法：
      - https://abc.workers.dev/check?sstp=vpn:vpn@
      - abc.workers.dev                （自动补 https:// 与 /check?sstp=vpn:vpn@）
      - https://abc.workers.dev/check  （自动补查询串）
    """
    value = (raw or "").strip()
    if not value:
        raise ConfigError(
            "未配置检测 Worker 地址。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），"
            "或本地运行时设置环境变量 CHECK_WORKER。"
        )
    lowered = value.lower()
    if any(marker.lower() in lowered for marker in PLACEHOLDER_MARKERS):
        raise ConfigError(
            "检测地址仍是占位符。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），工作流会自动拼出检测地址。"
        )
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        value = "https://" + value
    parts = urlsplit(value)
    if not parts.netloc:
        raise ConfigError(f"无法解析检测 Worker 地址：{value!r}")

    path = parts.path.rstrip("/")
    if not path.endswith("/check"):
        path = path + "/check"

    query = parts.query
    if "sstp=" not in query:
        query = (query + "&" if query else "") + "sstp=vpn:vpn@"
    else:
        params = [item for item in query.split("&") if item]
        for i, item in enumerate(params):
            if item.startswith("sstp="):
                target = item[len("sstp="):]
                if "@" not in target:
                    params[i] = "sstp=" + (target or "vpn:vpn") + "@"
        query = "&".join(params)
    return f"{parts.scheme}://{parts.netloc}{path}?{query}"


def normalize_endpoint(raw: str) -> str | None:
    """把 `IP:端口` / 域名 / IPv6 归一化成可用的 `host:port` 或 `[v6]:port`。"""
    text = (raw or "").strip()
    if not text:
        return None
    text = text.split("#", 1)[0].strip().split("/", 1)[0].strip()
    if not text:
        return None

    host: str
    port: str
    if text.startswith("["):
        match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", text)
        if not match:
            return None
        host = match.group(1)
        port = match.group(2) or "443"
    else:
        colons = text.count(":")
        if colons == 0:
            host, port = text, "443"
        elif colons == 1:
            host, port = text.rsplit(":", 1)
        else:  # 裸 IPv6
            host, port = text, "443"
        if colons <= 1 and not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            return None

    try:
        port_number = int(port)
    except ValueError:
        return None
    if not 1 <= port_number <= 65535:
        return None
    if ":" in host:
        return f"[{host}]:{port_number}"
    return f"{host}:{port_number}"


def split_host_port(endpoint: str, default_port: int = 443) -> tuple[str, int]:
    """拆分归一化后的 `host:port` 或 `[v6]:port`。"""
    text = endpoint.strip()
    if text.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", text)
        if match:
            return match.group(1), int(match.group(2) or default_port)
    if ":" in text:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            return host, int(port)
    return text, default_port


def parse_edge_hosts(raw: str) -> list[str]:
    endpoints: list[str] = []
    seen: set[str] = set()
    for item in raw.split(","):
        endpoint = normalize_endpoint(item)
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            endpoints.append(endpoint)
    return endpoints


def derive_nodes_url() -> str:
    """从 GITHUB_REPOSITORY 推导 nodes.txt 地址；本地运行回退占位。"""
    explicit = os.environ.get("NODES_URL", "").strip()
    if explicit:
        return explicit
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "/" in repo:
        owner, name = repo.split("/", 1)
        if owner and name:
            return f"https://{owner}.github.io/{name}/nodes.txt"
    return "https://<owner>.github.io/<repo>/nodes.txt"


@dataclass(frozen=True)
class Config:
    vpngate_api: str
    vpngate_mirror: str
    worker_base: str
    concurrency: int
    check_timeout: float
    deadline_s: float
    http_timeout: float
    max_check_nodes: int
    public_dir: str
    template_html: str
    edge_hosts: tuple[str, ...]
    optimal_api: str
    nodes_url: str
    min_success_ratio: float
    max_residential_per_country: int
    max_datacenter_per_country: int
    vpngate_extra_mirrors: tuple[str, ...] = DEFAULT_VPNGATE_EXTRA_MIRRORS
    check_retries: int = 0
    edge_per_node: int = OWNER_RELAY_COPIES_PER_EXIT
    fast_latency_ms: int = 1500
    edge_probe_timeout: float = 3.5
    probe_edges: bool = True
    merge_mirror: bool = True
    allowed_countries: tuple[str, ...] = ("HK", "JP", "SG", "US")
    allowed_network_types: tuple[str, ...] = ("residential", "mobile")
    max_mobile_per_country: int = OWNER_MAX_MOBILE_PER_COUNTRY
    max_export_latency_ms: int = OWNER_MAX_EXPORT_LATENCY_MS

    def __post_init__(self) -> None:
        if self.edge_per_node != OWNER_RELAY_COPIES_PER_EXIT:
            raise ConfigError("每个出口必须恰好配置两条不同反代域名")
        if not 1 <= self.max_residential_per_country <= OWNER_MAX_RESIDENTIAL_PER_COUNTRY:
            raise ConfigError("每地区住宅节点上限必须在1到8之间")
        if not 1 <= self.max_mobile_per_country <= OWNER_MAX_MOBILE_PER_COUNTRY:
            raise ConfigError("每地区移动节点上限必须在1到4之间")
        if not 1 <= self.max_export_latency_ms <= OWNER_MAX_EXPORT_LATENCY_MS:
            raise ConfigError("MAX_EXPORT_LATENCY_MS必须在1到1500之间，不能关闭或放宽硬限制")
        allowed_countries = {str(code).strip().upper() for code in self.allowed_countries}
        if not allowed_countries or not allowed_countries.issubset(EXPORT_COUNTRY_ALLOWLIST):
            raise ConfigError("国家白名单为空或包含非HK/JP/SG/US地区（ALLOWED_COUNTRIES）")
        allowed_types = {str(kind).strip().lower() for kind in self.allowed_network_types}
        if "residential" not in allowed_types or not allowed_types.issubset(EXPORT_NETWORK_ALLOWLIST):
            raise ConfigError("ALLOWED_NETWORK_TYPES必须包含residential，且只能允许residential/mobile")

    @classmethod
    def load(cls) -> "Config":
        raw_worker = os.environ.get("CHECK_WORKER", "").strip()
        if not raw_worker:
            domain = os.environ.get("DOMAIN", "").strip()
            if domain:
                raw_worker = f"https://{domain}/check?sstp=vpn:vpn@"
        worker_base = normalize_worker_base(raw_worker)

        static_raw = os.environ.get("HOSTS_ENTRY", "").strip()
        if not static_raw:
            static_raw = os.environ.get("EDGE_HOSTS", "").strip()
        edge_hosts = parse_edge_hosts(static_raw) if static_raw else []
        if not edge_hosts:
            edge_hosts = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]

        if "VPNGATE_EXTRA_MIRRORS" in os.environ:
            extra_mirrors = tuple(
                u.strip() for u in os.environ["VPNGATE_EXTRA_MIRRORS"].split(",") if u.strip()
            )
        else:
            extra_mirrors = DEFAULT_VPNGATE_EXTRA_MIRRORS

        min_success_ratio = _env_float("MIN_SUCCESS_RATIO", 0.10, minimum=0.0)
        if not 0.0 <= min_success_ratio <= 1.0:
            raise ConfigError("MIN_SUCCESS_RATIO 必须在 0 到 1 之间")

        allowed_countries = tuple(
            code.strip().upper()
            for code in os.environ.get("ALLOWED_COUNTRIES", "HK,JP,SG,US").split(",")
            if code.strip()
        )
        allowed_network_types = tuple(
            kind.strip().lower()
            for kind in os.environ.get("ALLOWED_NETWORK_TYPES", "residential,mobile").split(",")
            if kind.strip()
        )
        if not allowed_countries or not set(allowed_countries).issubset(EXPORT_COUNTRY_ALLOWLIST):
            raise ConfigError("ALLOWED_COUNTRIES 必须至少包含一个允许地区，且只能是 HK,JP,SG,US")
        if (
            "residential" not in allowed_network_types
            or not set(allowed_network_types).issubset(EXPORT_NETWORK_ALLOWLIST)
        ):
            raise ConfigError("ALLOWED_NETWORK_TYPES 必须包含 residential，且只能使用 residential,mobile")

        return cls(
            vpngate_api=os.environ.get("VPNGATE_API", DEFAULT_VPNGATE_API),
            vpngate_mirror=os.environ.get("VPNGATE_MIRROR", DEFAULT_VPNGATE_MIRROR),
            worker_base=worker_base,
            concurrency=_env_int("CHECK_CONCURRENCY", 4, minimum=1),
            check_timeout=_env_float("CHECK_TIMEOUT", 25.0, minimum=1.0),
            deadline_s=_env_float("CHECK_DEADLINE", 1200.0, minimum=30.0),
            http_timeout=_env_float("HTTP_TIMEOUT", 60.0, minimum=5.0),
            max_check_nodes=_env_int("MAX_CHECK_NODES", 0),
            public_dir=os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public")),
            template_html=os.path.join(REPO_DIR, "web", "index.html"),
            edge_hosts=tuple(edge_hosts),
            optimal_api=os.environ.get("OPTIMAL_API", DEFAULT_OPTIMAL_API),
            nodes_url=derive_nodes_url(),
            min_success_ratio=min_success_ratio,
            max_residential_per_country=_env_int("MAX_RESIDENTIAL_PER_COUNTRY", 8, minimum=1),
            max_datacenter_per_country=_env_int("MAX_DATACENTER_PER_COUNTRY", 30),
            vpngate_extra_mirrors=extra_mirrors,
            check_retries=_env_int("CHECK_RETRIES", 0, minimum=0),
            edge_per_node=_env_int("EDGE_PER_NODE", OWNER_RELAY_COPIES_PER_EXIT, minimum=1),
            fast_latency_ms=_env_int("FAST_LATENCY_MS", 1500, minimum=0),
            edge_probe_timeout=_env_float("EDGE_PROBE_TIMEOUT", 3.5, minimum=0.5),
            probe_edges=_env_bool("PROBE_EDGES", True),
            merge_mirror=_env_bool("MERGE_MIRROR", True),
            allowed_countries=allowed_countries,
            allowed_network_types=allowed_network_types,
            max_mobile_per_country=_env_int("MAX_MOBILE_PER_COUNTRY", OWNER_MAX_MOBILE_PER_COUNTRY, minimum=1),
            max_export_latency_ms=_env_int("MAX_EXPORT_LATENCY_MS", OWNER_MAX_EXPORT_LATENCY_MS, minimum=1),
        )


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def make_session(pool_size: int = 32, retries: int = 2) -> requests.Session:
    session = requests.Session()
    if retries > 0:
        retry: Retry | int = Retry(
            total=retries,
            connect=retries,
            read=retries,
            backoff_factor=0.5,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset({"GET"}),
            raise_on_status=False,
        )
    else:
        retry = 0
    adapter = HTTPAdapter(
        pool_connections=pool_size,
        pool_maxsize=pool_size,
        max_retries=retry,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; gate-checker)"})
    return session


# ---------------------------------------------------------------------------
# 数据抓取与解析（支持多源合并扩大候选池）
# ---------------------------------------------------------------------------
def _parse_mirror_response(resp: requests.Response) -> list[dict[str, Any]]:
    text = resp.text or ""
    head = "\n".join(text.splitlines()[:10])
    if "HostName" in head:
        return parse_csv(text)
    return parse_mirror_json(resp.json())


def fetch_vpngate(cfg: Config, session: requests.Session) -> tuple[list[dict[str, Any]], str]:
    combined: list[dict[str, Any]] = []
    has_primary = False
    mirror_hits = 0

    try:
        log("VPN GATE", f"获取官方 API: {cfg.vpngate_api}")
        resp = session.get(cfg.vpngate_api, timeout=cfg.http_timeout)
        resp.raise_for_status()
        rows = parse_csv(resp.text)
        if rows:
            log("VPN GATE", f"主源(官方 API) 获取到 {len(rows)} 个原始节点")
            combined.extend(rows)
            has_primary = True
        else:
            log("VPN GATE", "主源(官方 API) 返回 0 行数据")
    except Exception as exc:  # noqa: BLE001 - 需要降级/合并镜像
        log("VPN GATE", f"官方 API 获取失败: {exc}")

    raw_mirrors: list[str] = []
    for url in (*cfg.vpngate_extra_mirrors, cfg.vpngate_mirror):
        cleaned = (url or "").strip()
        if cleaned and cleaned not in raw_mirrors:
            raw_mirrors.append(cleaned)

    # 本地集成测试仅 mock 主源时不意外访问外网默认镜像；若显式提供本地镜像桩则正常执行
    if _is_loopback_url(cfg.vpngate_api):
        raw_mirrors = [u for u in raw_mirrors if _is_loopback_url(u)]

    if cfg.merge_mirror or not combined:
        mirror_timeout = min(cfg.http_timeout, 25.0)
        for url in raw_mirrors:
            try:
                label = "补充镜像" if combined else "回退镜像"
                log("VPN GATE", f"获取{label}: {url}")
                resp = session.get(url, timeout=mirror_timeout)
                resp.raise_for_status()
                rows = _parse_mirror_response(resp)
                if rows:
                    log("VPN GATE", f"{label}获取到 {len(rows)} 个原始节点")
                    combined.extend(rows)
                    mirror_hits += 1
                    if not cfg.merge_mirror:
                        break
            except Exception as exc:  # noqa: BLE001
                log("VPN GATE", f"镜像获取失败(忽略继续): {exc}")

    if not combined:
        die("VPN GATE", "官方 API 与回退镜像均不可用，数据源完全失败")

    if has_primary and mirror_hits:
        source = (
            f"vpngate.net/api/iphone + {mirror_hits} mirrors"
            if mirror_hits > 1
            else "vpngate.net/api/iphone + github-mirror"
        )
    elif has_primary:
        source = "vpngate.net/api/iphone"
    elif mirror_hits == 1:
        source = "github-mirror"
    else:
        source = f"{mirror_hits} mirrors"
    return combined, source


def parse_csv(text: str) -> list[dict[str, Any]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, line in enumerate(lines):
        if line.lstrip("#").startswith("HostName"):
            header_idx = i
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = [h.strip().lstrip("*").lower() for h in lines[header_idx].lstrip("#").split(",")]
    column = {name: idx for idx, name in enumerate(header) if name}

    def pick(*names: str, default: int | None = None) -> int | None:
        for name in names:
            if name in column:
                return column[name]
        return default

    idx_host = pick("hostname", default=0)
    idx_ip = pick("ip", default=1)
    idx_long = pick("countrylong", default=5)
    idx_short = pick("countryshort", default=6)
    idx_ping = pick("ping")
    idx_score = pick("score")
    idx_config = pick("openvpn_configdata_base64")
    if idx_config is None:
        idx_config = next(
            (i for i, name in enumerate(header) if "base64" in name),
            len(header) - 1,
        )

    rows: list[dict[str, Any]] = []
    for line in lines[header_idx + 1:]:
        if line.startswith(("*", "#")):
            continue
        try:
            fields = next(csv.reader(io.StringIO(line)))
        except Exception:  # noqa: BLE001 - 坏行直接跳过
            continue
        if len(fields) <= max(idx_host or 0, idx_ip or 0):
            continue

        def cell(index: int | None) -> str:
            if index is None or index >= len(fields):
                return ""
            return fields[index].strip()

        host = cell(idx_host)
        ip = cell(idx_ip)
        if not host or not ip:
            continue

        def to_int(index: int | None) -> int | None:
            raw = cell(index)
            return int(raw) if raw.isdigit() else None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": cell(idx_long),
                "country_short": cell(idx_short),
                "config_b64": cell(idx_config),
                "ping": to_int(idx_ping),
                "score": to_int(idx_score),
            }
        )
    return rows


def parse_mirror_json(data: Any) -> list[dict[str, Any]]:
    servers: list[dict[str, Any]] = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict) and item.get("hostname"):
            servers.append(item)

    rows: list[dict[str, Any]] = []
    for server in servers:
        if not isinstance(server, dict):
            continue
        host = str(server.get("hostname") or server.get("host") or "").strip()
        ip = str(server.get("ip") or "").strip()
        if not host or not ip:
            continue

        def as_int(key: str) -> int | None:
            try:
                return int(str(server.get(key) or "").strip())
            except (TypeError, ValueError):
                return None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": str(
                    server.get("countrylong") or server.get("country_long") or server.get("country") or ""
                ).strip(),
                "country_short": str(
                    server.get("countryshort") or server.get("country_short") or ""
                ).strip(),
                "config_b64": str(
                    server.get("openvpn_configdata_base64") or server.get("config_b64") or ""
                ).strip(),
                "ping": as_int("ping"),
                "score": as_int("score"),
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 筛选 SSTP 节点
# ---------------------------------------------------------------------------
@dataclass
class Node:
    host: str
    port: int
    ip: str
    country: str
    country_code: str
    ping: int | None = None
    score: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "ip": self.ip,
            "country": self.country,
            "country_code": self.country_code,
            "ping": self.ping,
            "score": self.score,
        }


def to_sstp_nodes(rows: Iterable[dict[str, Any]]) -> list[Node]:
    nodes: list[Node] = []
    for row in rows:
        config_b64 = row.get("config_b64") or ""
        if not config_b64:
            continue
        try:
            config = base64.b64decode(config_b64, validate=False).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        if not _PROTO_TCP_RE.search(config):
            continue
        match = _REMOTE_RE.search(config)
        if not match:
            continue
        port = int(match.group(2))
        if not 1 <= port <= 65535:
            continue

        host = (row.get("host") or "").strip().lower()
        if not host:
            continue
        # VPN Gate 主机名有时是 public-vpn-153，有时已是完整域名
        if "." not in host:
            host = f"{host}.opengw.net"

        nodes.append(
            Node(
                host=host,
                port=port,
                ip=(row.get("ip") or "").strip(),
                country=(row.get("country_long") or "").strip(),
                country_code=(row.get("country_short") or "").strip().upper(),
                ping=row.get("ping"),
                score=row.get("score"),
            )
        )
    return nodes


def dedupe_nodes(nodes: Iterable[Node]) -> list[Node]:
    """按 (host, port) 与 (ip, port) 双重去重，避免多源合并后重复检测同一台机器。"""
    seen_host: set[tuple[str, int]] = set()
    seen_ip: set[tuple[str, int]] = set()
    unique: list[Node] = []
    for node in nodes:
        host_key = (node.host, node.port)
        ip_key = (node.ip, node.port)
        if host_key in seen_host or (node.ip and ip_key in seen_ip):
            continue
        seen_host.add(host_key)
        if node.ip:
            seen_ip.add(ip_key)
        unique.append(node)
    return unique


def prioritize(nodes: list[Node]) -> list[Node]:
    """按 Ping 升序、Score 降序预排序，让抽样先测质量更好的节点。"""
    return sorted(
        nodes,
        key=lambda n: (n.ping is None, n.ping or 0, -(n.score or 0), n.host),
    )


# ---------------------------------------------------------------------------
# 分类（以 Worker 的出口信息为准，缺失时才看 Operator 关键字）
# ---------------------------------------------------------------------------
def _normalize_optional_bool(value: Any) -> bool | None:
    """Normalize JSON boolean-like values without treating unknown strings as False."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "1", "yes", "y", "on"}:
            return True
        if normalized in {"false", "0", "no", "n", "off"}:
            return False
    return None


def classify_network(
    org: str | None,
    is_datacenter: Any,
    is_mobile: Any = None,
    asn_type: Any = None,
    company_type: Any = None,
) -> str:
    """仅凭正向ISP/固定宽带证据认定住宅；非hosting本身不等于住宅。"""
    datacenter_flag = _normalize_optional_bool(is_datacenter)
    mobile_flag = _normalize_optional_bool(is_mobile)
    asn_kind = str(asn_type or "").strip().lower()
    company_kind = str(company_type or "").strip().lower()
    upper = (org or "").upper()

    if datacenter_flag is True or "hosting" in {asn_kind, company_kind}:
        return "datacenter"
    if mobile_flag is True:
        return "mobile"
    # Carrier/ASN names identify an operator, not necessarily a mobile access IP.
    # Without an explicit per-IP mobile flag, keep the result unknown for review.

    # company.type describes the specific IP range and takes precedence over ASN-wide type.
    effective_type = company_kind if company_kind not in {"", "unknown"} else asn_kind
    if effective_type not in {"", "unknown", "isp"}:
        return "unknown"

    # is_hosting=false only means "not identified as hosting"; it is not residential proof.
    if datacenter_flag is None and not effective_type and upper and any(
        keyword in upper for keyword in DATA_CENTER_ORG_KEYWORDS
    ):
        return "datacenter"
    if upper and any(keyword in upper for keyword in RESIDENTIAL_ORG_KEYWORDS):
        return "residential"
    return "unknown"


# ---------------------------------------------------------------------------
# 检测（智能重试 + HTTP 429 熔断，保护 Cloudflare Worker 免费额度）
# ---------------------------------------------------------------------------
def _is_retryable_failure(result: dict[str, Any]) -> bool:
    if result.get("success") or result.get("rate_limited"):
        return False
    err = str(result.get("error") or "").lower()
    if not err:
        return True
    return not any(marker in err for marker in NON_RETRYABLE_ERROR_MARKERS)


def _check_once(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
) -> dict[str, Any]:
    result: dict[str, Any] = node.to_dict()
    result.update(
        {
            "protocol": "sstp",
            "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
            "status": "failed",
            "success": False,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "exit": None,
            "latency_ms": None,
            "colo": None,
            "error": None,
            "worker_error": False,
            "rate_limited": False,
            "residential": "unknown",
            "network_type": "unknown",
        }
    )
    url = worker_base + quote(f"{node.host}:{node.port}", safe="")
    try:
        response = session.get(url, timeout=timeout)
        if response.status_code != 200:
            result["error"] = f"HTTP {response.status_code}"
            result["worker_error"] = True
            if response.status_code == 429:
                result["rate_limited"] = True
            return result

        payload = response.json()
        success = bool(payload.get("success"))
        result["success"] = success
        result["status"] = "success" if success else "failed"
        result["latency_ms"] = payload.get("responseTime")
        result["colo"] = payload.get("colo")
        result["error"] = None if success else (
            payload.get("error") or payload.get("message") or "check failed"
        )
        lookup_warning = payload.get("lookupWarning")
        if lookup_warning:
            result["lookup_warning"] = str(lookup_warning)[:500]

        exit_info = payload.get("exit") or {}
        if success and exit_info:
            asn = exit_info.get("asn") or {}
            company = exit_info.get("company") or {}
            asn_org = str(asn.get("org") or asn.get("name") or "").strip()
            company_name = str(company.get("name") or "").strip()
            org = company_name or asn_org
            org_evidence = " ".join(value for value in (company_name, asn_org) if value)
            asn_type = asn.get("type")
            company_type = company.get("type")
            result["exit"] = {
                "ip": exit_info.get("ip"),
                "country": exit_info.get("country"),
                "country_code": exit_info.get("country_code"),
                "city": exit_info.get("city"),
                "continent": exit_info.get("continent"),
                "asn": asn.get("asn"),
                "org": org,
                "asn_org": asn_org or None,
                "company_name": company_name or None,
                "asn_type": asn_type,
                "company_type": company_type,
                "is_datacenter": exit_info.get("is_datacenter"),
                "is_mobile": exit_info.get("is_mobile"),
            }
            network_type = classify_network(
                org_evidence or org,
                exit_info.get("is_datacenter"),
                exit_info.get("is_mobile"),
                asn_type=asn_type,
                company_type=company_type,
            )
            result["network_type"] = network_type
            result["residential"] = network_type
        elif success:
            result["residential"] = "unknown"
        return result
    except Exception as exc:  # noqa: BLE001 - 单节点失败不影响整体
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["worker_error"] = True
        return result


def check_one(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
    retries: int = 0,
    retry_delay: float = 1.5,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    if stop_event is not None and stop_event.is_set():
        stub = node.to_dict()
        stub.update(
            {
                "protocol": "sstp",
                "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
                "status": "failed",
                "success": False,
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "exit": None,
                "latency_ms": None,
                "colo": None,
                "error": "Worker 限流保护，已跳过剩余检测",
                "worker_error": True,
                "rate_limited": True,
                "residential": "unknown",
                "network_type": "unknown",
                "attempts": 0,
            }
        )
        return stub

    attempts = 1
    result = _check_once(node, session, worker_base, timeout)
    if result.get("rate_limited") and stop_event is not None:
        stop_event.set()
        result["attempts"] = attempts
        return result

    for _ in range(max(0, retries)):
        if result.get("success") or not _is_retryable_failure(result):
            break
        if stop_event is not None and stop_event.is_set():
            break
        if retry_delay > 0:
            time.sleep(retry_delay)
        attempts += 1
        result = _check_once(node, session, worker_base, timeout)
        if result.get("rate_limited") and stop_event is not None:
            stop_event.set()
            break

    result["attempts"] = attempts
    return result


def check_all(
    nodes: list[Node],
    session: requests.Session,
    cfg: Config,
) -> tuple[list[dict[str, Any]], int]:
    """并发检测；返回 (结果列表, 因整体超时未完成的数量)。"""
    results: list[dict[str, Any]] = []
    deadline = time.monotonic() + cfg.deadline_s
    retries = 0 if _is_loopback_url(cfg.worker_base) else cfg.check_retries
    stop_event = threading.Event()
    with ThreadPoolExecutor(max_workers=cfg.concurrency) as pool:
        futures = {
            pool.submit(
                check_one, node, session, cfg.worker_base, cfg.check_timeout, retries, 1.5, stop_event
            ): node
            for node in nodes
        }
        pending = set(futures)
        try:
            for future in as_completed(pending, timeout=max(0.1, deadline - time.monotonic())):
                pending.discard(future)
                results.append(future.result())
        except TimeoutError:
            log("CLOUDFLARE WORKER", f"整体检测超时（{cfg.deadline_s:.0f}s），未完成的节点按失败处理")

    timed_out = 0
    for future in pending:
        node = futures[future]
        if future.done() and not future.cancelled():
            # 截止瞬间刚好完成的请求，结果依然有效，不要丢掉
            try:
                results.append(future.result())
                continue
            except Exception:  # noqa: BLE001
                pass
        future.cancel()
        stub = node.to_dict()
        stub.update(
            {
                "protocol": "sstp",
                "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
                "status": "failed",
                "success": False,
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "exit": None,
                "latency_ms": None,
                "colo": None,
                "error": "整体检测超时，未完成",
                "worker_error": False,
                "residential": "unknown",
                "network_type": "unknown",
                "attempts": 0,
            }
        )
        results.append(stub)
        timed_out += 1

    if stop_event.is_set():
        log("CLOUDFLARE WORKER", "检测到 HTTP 429 限流，已自动熔断剩余检测以保护免费额度")

    # Completion order is nondeterministic under concurrency. Restore the input
    # priority order so equal-latency results cannot reorder subscription output.
    node_order = {(node.host, node.port): index for index, node in enumerate(nodes)}
    results.sort(
        key=lambda item: node_order.get(
            (str(item.get("host") or ""), int(item.get("port") or 0)),
            len(node_order),
        )
    )
    return results, timed_out


# ---------------------------------------------------------------------------
# 优选入口（API 合并 + Cloudflare 探活 + 443/非 443 交替排序；零 Worker 额度消耗）
# ---------------------------------------------------------------------------
def fetch_optimal_endpoints(cfg: Config, session: requests.Session) -> list[str]:
    raw = (cfg.optimal_api or "").strip()
    if not raw:
        return []
    endpoints: list[str] = []
    seen: set[str] = set()
    for url in (u.strip() for u in raw.split(",") if u.strip()):
        try:
            log("OPTIMAL API", f"请求优选 API: {url}")
            response = session.get(url, timeout=min(cfg.http_timeout, 15))
            if response.status_code != 200:
                log("OPTIMAL API", f"API 返回状态码异常: {response.status_code}")
                continue
            count = 0
            for line in response.text.splitlines():
                endpoint = normalize_endpoint(line)
                if endpoint and endpoint not in seen:
                    seen.add(endpoint)
                    endpoints.append(endpoint)
                    count += 1
            log("OPTIMAL API", f"成功从 API 获取到 {count} 个优选端点")
        except Exception as exc:  # noqa: BLE001
            log("OPTIMAL API", f"拉取优选 API 失败 ({url}): {exc}")
    return endpoints


def probe_one_edge(endpoint: str, timeout: float) -> tuple[str, int, bool, int | None]:
    """执行 TCP/TLS + /cdn-cgi/trace 校验，剔除失联或已脱离 Cloudflare 的优选入口。"""
    host, port = split_host_port(endpoint, 443)
    is_ip = _is_ip_literal(host)
    # 使用入口自身域名做 SNI/Host 校验（不能使用 workers.dev，否则第三方 CF 域会拒绝 SNI）
    sni = None if is_ip else host
    req_host = "cloudflare.com" if is_ip else host
    req = (
        f"GET /cdn-cgi/trace HTTP/1.1\r\n"
        f"Host: {req_host}\r\n"
        f"User-Agent: Mozilla/5.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")

    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port not in NON_TLS_PORTS:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=sni) as tls_sock:
                    tls_sock.sendall(req)
                    raw = _recv_http_sample(tls_sock)
            else:
                sock.sendall(req)
                raw = _recv_http_sample(sock)

        first_line = raw.splitlines()[0].strip() if raw else ""
        lower = raw.lower()
        status_match = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b", first_line, re.I)
        is_cf = bool(
            status_match
            and status_match.group(1) == "200"
            and "colo=" in lower
            and ("cf-ray:" in lower or "server: cloudflare" in lower)
        )
        if not is_cf:
            return endpoint, port, False, None
        ms = int((time.monotonic() - t0) * 1000)
        return endpoint, port, True, ms
    except Exception:  # noqa: BLE001
        return endpoint, port, False, None


def _recv_http_sample(sock: socket.socket, limit: int = 4096) -> str:
    chunks: list[bytes] = []
    received = 0
    while received < limit:
        try:
            data = sock.recv(min(2048, limit - received))
        except socket.timeout:
            break
        if not data:
            break
        chunks.append(data)
        received += len(data)
        if b"colo=" in data.lower():
            break
    return b"".join(chunks).decode("utf-8", errors="ignore")


def probe_edge_hosts(endpoints: list[str], timeout: float) -> list[str]:
    """并发探活优选入口，按延迟排序并交替排列 443 与非 443 端口，同时输出失效名单。"""
    if not endpoints:
        return []
    alive_443: list[tuple[int, str]] = []
    alive_other: list[tuple[int, str]] = []
    failed: list[str] = []
    workers = min(16, max(1, len(endpoints)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe_one_edge, ep, timeout) for ep in endpoints]
        for fut in as_completed(futures):
            ep, port, ok, ms = fut.result()
            if ok and ms is not None:
                if port == 443:
                    alive_443.append((ms, ep))
                else:
                    alive_other.append((ms, ep))
            else:
                failed.append(ep)

    alive_443.sort(key=lambda x: x[0])
    alive_other.sort(key=lambda x: x[0])

    interleaved: list[str] = []
    i = j = 0
    while i < len(alive_443) or j < len(alive_other):
        if i < len(alive_443):
            interleaved.append(alive_443[i][1])
            i += 1
        if j < len(alive_other):
            interleaved.append(alive_other[j][1])
            j += 1

    log(
        "EDGE POOL",
        f"真 CF 优选探活: 候选 {len(endpoints)} -> 可用 {len(interleaved)} "
        f"(443端口 {len(alive_443)} / 其他端口 {len(alive_other)})",
    )
    if failed:
        log("EDGE POOL", f"失效/非CF优选入口 ({len(failed)}): {', '.join(sorted(failed))}")
    return interleaved


def resolve_edge_hosts(cfg: Config, session: requests.Session) -> tuple[list[str], int]:
    """返回 (可用优选入口列表, 合并去重后的总候选入口数)。"""
    api_endpoints = fetch_optimal_endpoints(cfg, session)
    combined: list[str] = []
    seen: set[str] = set()
    for endpoint in api_endpoints + list(cfg.edge_hosts):
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            combined.append(endpoint)
    if not combined:  # 双保险：静态池在 Config 里已兜底，这里再兜一次
        combined = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]
    total_candidates = len(combined)
    log(
        "EDGE POOL",
        f"入口地址池: 静态/配置 {len(cfg.edge_hosts)} 个, API {len(api_endpoints)} 个, 合并 {total_candidates} 个",
    )
    if _is_loopback_url(cfg.worker_base):
        log("EDGE POOL", "本地回环 Worker 测试模式，跳过公网反代探活")
        return combined, total_candidates
    if not cfg.probe_edges:
        raise ConfigError("生产环境必须启用 PROBE_EDGES=1；拒绝使用未经探活的反代入口")
    probed = probe_edge_hosts(combined, cfg.edge_probe_timeout)
    if not probed:
        raise ConfigError("全部优选反代探活失败，拒绝回退到未经验证的入口；保留上一版订阅")
    return probed, total_candidates


def get_combined_edge_hosts(cfg: Config, session: requests.Session) -> list[str]:
    active, _ = resolve_edge_hosts(cfg, session)
    return active


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sanitize_remark(text: str) -> str:
    """备注会出现在 nodes.txt 的 `入口#备注$链接` 里，去掉分隔符与换行。"""
    return re.sub(r"[#$\r\n]", "", text).strip() or "节点"


def summarize_failure_reasons(results: list[dict[str, Any]]) -> dict[str, int]:
    """Return stable, low-cardinality failure buckets for run diagnostics."""
    counts: dict[str, int] = {}
    for result in results:
        if result.get("success"):
            continue
        error = str(result.get("error") or "").strip()
        lowered = error.lower()
        if result.get("rate_limited"):
            reason = "HTTP 429"
        elif result.get("worker_error"):
            if lowered.startswith("http ") and len(error.split()) >= 2:
                reason = " ".join(error.split()[:2]).upper()
            elif ":" in error:
                reason = error.split(":", 1)[0][:60]
            else:
                reason = "worker_error"
        elif "handshake" in lowered:
            reason = "handshake_failure"
        elif "timeout" in lowered or "timed out" in lowered:
            reason = "timeout"
        elif error:
            reason = error[:80]
        else:
            reason = "unknown"
        counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def summarize_lookup_warnings(results: list[dict[str, Any]]) -> dict[str, int]:
    """Group non-fatal exit-intelligence warnings without hiding confirmed proxy connectivity."""
    counts: dict[str, int] = {}
    for result in results:
        warning = str(result.get("lookup_warning") or "").strip()
        if not warning:
            continue
        lowered = warning.lower()
        if "429" in lowered or "rate limit" in lowered or "额度" in warning:
            reason = "IPLocate 429/quota"
        elif "未配置" in warning or "not configured" in lowered:
            reason = "IPLocate API key missing"
        elif "timeout" in lowered or "超时" in warning:
            reason = "IPLocate timeout"
        elif "http " in lowered:
            match = re.search(r"HTTP\s+(\d{3})", warning, re.I)
            reason = f"IPLocate HTTP {match.group(1)}" if match else "IPLocate HTTP error"
        elif "网络错误" in warning or "network error" in lowered:
            reason = "IPLocate network error"
        elif "无效" in warning or "invalid" in lowered:
            reason = "IPLocate invalid response"
        else:
            reason = "IPLocate other warning"
        counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def build_outputs(
    results: list[dict[str, Any]],
    raw_count: int,
    sstp_count: int,
    source: str,
    worker_host: str,
    duration_s: float,
    timed_out: int,
    edge_total: int = 0,
    edge_alive: int = 0,
    worker_requests: int = 0,
) -> dict[str, Any]:
    available = [r for r in results if r.get("success")]
    countries: dict[str, dict[str, Any]] = {}
    for result in available:
        node = dict(result)
        exit_info = node.get("exit")
        if not isinstance(exit_info, dict):
            exit_info = {}
        exit_code = str(exit_info.get("country_code") or "").strip().upper()
        if re.fullmatch(r"[A-Z]{2}", exit_code):
            # 保留 VPN Gate 原始节点国家，国家分组改用 Worker 实测出口国家。
            if not node.get("vpngate_country"):
                node["vpngate_country"] = node.get("country")
            if not node.get("vpngate_country_code"):
                node["vpngate_country_code"] = node.get("country_code")
            node["country_code"] = exit_code
            exit_name = str(exit_info.get("country") or "").strip()
            node["country"] = exit_name or COUNTRY_ZH.get(exit_code) or exit_code

        network_type = node.get("network_type") or node.get("residential") or "unknown"
        node["network_type"] = network_type
        node["residential"] = network_type

        code = (str(node.get("country_code") or "").strip().upper() or "??")
        name = node.get("country") or COUNTRY_ZH.get(code) or code
        group = countries.setdefault(
            code,
            {
                "code": code, "name": name, "count": 0,
                "residential": 0, "mobile": 0, "datacenter": 0, "unknown": 0,
                "nodes": [],
            },
        )
        if group["name"] == code and name:
            group["name"] = name
        group["nodes"].append(node)

    network_order = {"residential": 0, "mobile": 1, "datacenter": 2, "unknown": 3}
    for group in countries.values():
        group["count"] = len(group["nodes"])
        group["residential"] = sum(1 for n in group["nodes"] if n.get("network_type") == "residential")
        group["mobile"] = sum(1 for n in group["nodes"] if n.get("network_type") == "mobile")
        group["datacenter"] = sum(1 for n in group["nodes"] if n.get("network_type") == "datacenter")
        group["unknown"] = (
            group["count"] - group["residential"] - group["mobile"] - group["datacenter"]
        )
        group["nodes"].sort(
            key=lambda n: (
                network_order.get(n.get("network_type") or "unknown", 3),
                n.get("latency_ms") is None,
                n.get("latency_ms") or 0,
            )
        )

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results),
        "success": len(available),
        "success_ratio": round(len(available) / len(results), 4) if results else 0.0,
        "failed": len(results) - len(available),
        "failure_reasons": summarize_failure_reasons(results),
        "worker_errors": sum(1 for r in results if r.get("worker_error")),
        "lookup_warning_count": sum(1 for r in results if r.get("lookup_warning")),
        "lookup_warning_reasons": summarize_lookup_warnings(results),
        "worker_requests": worker_requests,
        "timed_out": timed_out,
        "countries": len(countries),
        "residential_est": sum(1 for n in available if (n.get("network_type") or n.get("residential")) == "residential"),
        "mobile_est": sum(1 for n in available if (n.get("network_type") or n.get("residential")) == "mobile"),
        "datacenter_est": sum(1 for n in available if (n.get("network_type") or n.get("residential")) == "datacenter"),
        "unknown_est": sum(1 for n in available if (n.get("network_type") or n.get("residential") or "unknown") == "unknown"),
        "edge_total": edge_total,
        "edge_alive": edge_alive,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "worker_host": worker_host,
        "duration_s": round(duration_s, 1),
        "stats": stats,
        "countries": countries,
    }


def build_nodes_text(data: dict[str, Any], edge_hosts: list[str], cfg: Config) -> str:
    """仅导出指定国家的住宅/移动出口；每个出口必须配置两条独立反代线路。"""
    if not edge_hosts:
        raise ConfigError("优选入口池为空，无法生成 nodes.txt")

    unique_edge_hosts: list[str] = []
    seen_edge_hostnames: set[str] = set()
    for entry in edge_hosts:
        host, _ = split_host_port(entry, 443)
        host_key = host.lower()
        if host_key not in seen_edge_hostnames:
            seen_edge_hostnames.add(host_key)
            unique_edge_hosts.append(entry)

    if cfg.edge_per_node != OWNER_RELAY_COPIES_PER_EXIT:
        raise ConfigError("每个出口必须恰好配置两条不同反代域名")
    if not 1 <= cfg.max_residential_per_country <= OWNER_MAX_RESIDENTIAL_PER_COUNTRY:
        raise ConfigError("每地区住宅节点上限必须在1到8之间")
    if not 1 <= cfg.max_mobile_per_country <= OWNER_MAX_MOBILE_PER_COUNTRY:
        raise ConfigError("每地区移动节点上限必须在1到4之间")
    if not 1 <= cfg.max_export_latency_ms <= OWNER_MAX_EXPORT_LATENCY_MS:
        raise ConfigError("导出延迟硬上限必须在1到1500ms之间")
    copies = OWNER_RELAY_COPIES_PER_EXIT
    if len(unique_edge_hosts) < copies:
        raise ConfigError(
            f"每个节点需要 {copies} 条不同反代域名，但当前仅有 {len(unique_edge_hosts)} 条活跃域名"
        )

    allowed_countries = {str(code).strip().upper() for code in cfg.allowed_countries}
    allowed_types = {str(kind).strip().lower() for kind in cfg.allowed_network_types}
    if not allowed_countries or not allowed_countries.issubset(EXPORT_COUNTRY_ALLOWLIST):
        raise ConfigError("导出国家白名单为空或包含非 HK/JP/SG/US 地区，拒绝生成订阅")
    if "residential" not in allowed_types or not allowed_types.issubset(EXPORT_NETWORK_ALLOWLIST):
        raise ConfigError("导出网络类型必须包含 residential，且只能允许 residential/mobile")
    limits = {
        "residential": cfg.max_residential_per_country,
        "mobile": cfg.max_mobile_per_country,
    }
    type_order = {"residential": 0, "mobile": 1, "datacenter": 2, "unknown": 3}
    type_labels = {
        "residential": "住宅",
        "mobile": "移动",
        "datacenter": "机房",
        "unknown": "未知",
    }
    lines: list[str] = []
    seen_links: set[str] = set()
    relay_index = 0

    ordered = sorted(
        data["countries"].items(),
        key=lambda kv: (-int(kv[1].get("count") or 0), str(kv[1].get("code") or kv[0])),
    )
    for code, group in ordered:
        country_code = str(group.get("code") or code).strip().upper()
        if allowed_countries and country_code not in allowed_countries:
            continue
        name = COUNTRY_ZH.get(country_code) or group.get("name") or country_code

        by_type: dict[str, list[dict[str, Any]]] = {"residential": [], "mobile": []}
        nodes = sorted(
            group["nodes"],
            key=lambda n: (
                type_order.get(n.get("network_type") or n.get("residential") or "unknown", 3),
                n.get("latency_ms") is None,
                n.get("latency_ms") or 0,
                n.get("host") or "",
            ),
        )
        for node in nodes:
            # 即使旧数据按 VPN Gate 源国家分组，也必须有 Worker 实测出口国家才能进入订阅。
            exit_info = node.get("exit") or {}
            exit_code = str(exit_info.get("country_code") or "").strip().upper()
            if not re.fullmatch(r"[A-Z]{2}", exit_code) or exit_code != country_code:
                continue
            kind = node.get("network_type") or node.get("residential") or "unknown"
            if kind not in allowed_types or kind not in by_type:
                continue
            try:
                latency = float(node.get("latency_ms"))
            except (TypeError, ValueError):
                continue
            if not math.isfinite(latency) or latency < 0:
                continue
            if latency > min(cfg.max_export_latency_ms, OWNER_MAX_EXPORT_LATENCY_MS):
                continue
            by_type[kind].append(node)

        chosen: list[tuple[str, dict[str, Any]]] = []
        for kind in ("residential", "mobile"):
            if kind not in allowed_types:
                continue
            cap = limits[kind]
            picked = by_type[kind] if cap == 0 else by_type[kind][:cap]
            chosen.extend((kind, node) for node in picked)

        counters = {"residential": 0, "mobile": 0}
        for kind, node in chosen:
            link = f"sstp://vpn:vpn@{node['host']}:{node['port']}"
            if link in seen_links:
                continue
            seen_links.add(link)
            counters[kind] += 1
            remark_base = sanitize_remark(f"{name}-{type_labels[kind]}-{counters[kind]:02d}")

            picked_entries: list[str] = []
            for _ in range(copies):
                picked_entries.append(unique_edge_hosts[relay_index % len(unique_edge_hosts)])
                relay_index += 1

            for line_idx, entry in enumerate(picked_entries, start=1):
                suffix = f"-线{line_idx}" if len(picked_entries) > 1 else ""
                remark = sanitize_remark(f"{remark_base}{suffix}")
                lines.append("{}#{}$".format(entry, remark) + link)

    return "\n".join(lines) + ("\n" if lines else "")


def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    temp_path = f"{path}.tmp-{os.getpid()}"
    with open(temp_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(temp_path, path)


def write_outputs(
    data: dict[str, Any], cfg: Config, edge_hosts: list[str]
) -> tuple[str, str, str, str]:
    os.makedirs(cfg.public_dir, exist_ok=True)
    data_path = os.path.join(cfg.public_dir, "data.json")
    html_path = os.path.join(cfg.public_dir, "index.html")
    nodes_path = os.path.join(cfg.public_dir, "nodes.txt")

    nodes_text = build_nodes_text(data, edge_hosts, cfg)
    if not nodes_text.strip():
        raise ConfigError("国家/网络类型/延迟筛选后没有合格节点，拒绝覆盖上一版订阅")
    data["stats"]["exported_nodes"] = len([line for line in nodes_text.splitlines() if line.strip()])

    atomic_write_text(data_path, json.dumps(data, ensure_ascii=False, separators=(",", ":")))

    if os.path.exists(cfg.template_html):
        with open(cfg.template_html, "r", encoding="utf-8") as handle:
            html = handle.read()
    else:
        html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>VPN Gate SSTP</title></head>"
            "<body><h1>VPN Gate SSTP 节点</h1><pre id='out'>加载中…</pre></body>"
            "<script>fetch('data.json').then(r=>r.json())"
            ".then(d=>out.textContent=JSON.stringify(d.stats,null,2))"
            ".catch(e=>out.textContent='加载失败: '+e)</script></html>"
        )
    atomic_write_text(html_path, html)
    atomic_write_text(nodes_path, nodes_text)
    return data_path, html_path, nodes_path, nodes_text


def write_step_summary(data: dict[str, Any], nodes_count: int, cfg: Config) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    stats = data["stats"]
    worker_reqs = stats.get("worker_requests", 0)
    quota_pct = (worker_reqs / CF_FREE_DAILY_REQUESTS) * 100
    rows = [
        "| 指标 | 数值 |\n| :--- | ---: |\n",
        f"| 原始节点 | {stats['raw_nodes']} |\n",
        f"| SSTP 候选 | {stats['sstp_nodes']} |\n",
        f"| 已检测 | {stats['checked']} |\n",
        f"| 可用出口 | {stats['success']} |\n",
        f"| 成功率 | {stats.get('success_ratio', 0.0):.1%} |\n",
        f"| 失败 | {stats['failed']}（Worker 异常 {stats['worker_errors']}）|\n",
        f"| Worker 请求消耗 | {worker_reqs}（占免费日额 {quota_pct:.2f}%）|\n",
        f"| 国家/地区 | {stats['countries']} |\n",
        f"| 住宅 / 移动 / 机房 / 未知 | {stats['residential_est']} / {stats['mobile_est']} / {stats['datacenter_est']} / {stats['unknown_est']} |\n",
        f"| 活跃优选入口 | {stats.get('edge_alive', 0)} / {stats.get('edge_total', 0)} |\n",
        f"| 订阅输出行数 | {nodes_count} |\n",
        f"| 用时 | {data['duration_s']}s |\n",
        f"| 数据源 | {data['source']} |\n",
    ]
    top = sorted(data["countries"].values(), key=lambda g: -g["count"])[:5]
    if top:
        rows.append("\n**节点最多的 5 个国家/地区**\n\n| 国家/地区 | 数量 | 住宅 | 移动 |\n| :--- | ---: | ---: | ---: |\n")
        for group in top:
            rows.append(f"| {group['name']}（{group['code']}）| {group['count']} | {group['residential']} | {group['mobile']} |\n")
    rows.append(f"\n订阅地址：`{cfg.nodes_url}`\n")
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write("".join(rows))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def _display_path(path: str) -> str:
    try:
        return os.path.relpath(path, REPO_DIR)
    except ValueError:
        return path


def enforce_min_success_ratio(success_count: int, checked_count: int, minimum: float) -> float:
    """Reject a run whose measured success ratio is below the publication threshold."""
    ratio = success_count / checked_count if checked_count else 0.0
    if minimum > 0 and ratio < minimum:
        die(
            "RESULT",
            f"成功率 {ratio:.1%} 低于阈值 {minimum:.1%}，"
            "本次不发布（保留上一次产物）；确认无误可调低 MIN_SUCCESS_RATIO",
        )
    return ratio



def _diagnostic_latency(value: Any) -> float | None:
    try:
        latency = float(value)
    except (TypeError, ValueError):
        return None
    return latency if math.isfinite(latency) and latency >= 0 else None


def _diagnostic_ip_count(rows: list[dict[str, Any]]) -> int:
    return len({str(row.get("exit_ip") or "").strip() for row in rows if row.get("exit_ip")})


def build_exit_diagnostics(
    results: list[dict[str, Any]],
    thresholds_ms: tuple[int, ...] = (1500, 2000, 2500),
) -> dict[str, Any]:
    """Create a read-only exit/latency/provider report; never relax export policy."""
    target_countries = ("HK", "JP", "SG", "US")
    network_types = ("residential", "mobile", "datacenter", "unknown")
    successful = [result for result in results if result.get("success")]
    rows: list[dict[str, Any]] = []
    missing_exit_metadata = 0
    missing_country_metadata = 0
    all_exit_countries: dict[str, int] = {}

    for result in successful:
        exit_info = result.get("exit")
        if not isinstance(exit_info, dict) or not exit_info:
            missing_exit_metadata += 1
            continue
        country_code = str(exit_info.get("country_code") or "").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", country_code):
            missing_country_metadata += 1
            continue
        all_exit_countries[country_code] = all_exit_countries.get(country_code, 0) + 1
        if country_code not in target_countries:
            continue

        network_type = str(
            result.get("network_type") or result.get("residential") or "unknown"
        ).strip().lower()
        if network_type not in network_types:
            network_type = "unknown"

        rows.append(
            {
                "country_code": country_code,
                "network_type": network_type,
                "latency_ms": _diagnostic_latency(result.get("latency_ms")),
                "exit_ip": str(exit_info.get("ip") or "").strip() or None,
                "company_name": str(exit_info.get("company_name") or "").strip() or None,
                "asn_org": str(exit_info.get("asn_org") or "").strip() or None,
                "company_type": exit_info.get("company_type"),
                "asn_type": exit_info.get("asn_type"),
                "is_mobile": exit_info.get("is_mobile"),
                "is_datacenter": exit_info.get("is_datacenter"),
            }
        )

    country_summary: dict[str, Any] = {}
    for country_code in target_countries:
        country_rows = [row for row in rows if row["country_code"] == country_code]
        valid_latencies = [
            row["latency_ms"] for row in country_rows if row["latency_ms"] is not None
        ]
        country_summary[country_code] = {
            "success_nodes": len(country_rows),
            "unique_exit_ips": _diagnostic_ip_count(country_rows),
            "valid_latency_nodes": len(valid_latencies),
            "min_latency_ms": min(valid_latencies) if valid_latencies else None,
            "network_types": {
                kind: sum(1 for row in country_rows if row["network_type"] == kind)
                for kind in network_types
            },
        }

    threshold_counts: dict[str, Any] = {}
    for threshold in thresholds_ms:
        per_country: dict[str, Any] = {}
        for country_code in target_countries:
            country_rows = [
                row for row in rows
                if row["country_code"] == country_code
                and row["latency_ms"] is not None
                and row["latency_ms"] <= threshold
            ]
            per_country[country_code] = {
                "all": {
                    "nodes": len(country_rows),
                    "unique_exit_ips": _diagnostic_ip_count(country_rows),
                },
                **{
                    kind: {
                        "nodes": sum(1 for row in country_rows if row["network_type"] == kind),
                        "unique_exit_ips": _diagnostic_ip_count(
                            [row for row in country_rows if row["network_type"] == kind]
                        ),
                    }
                    for kind in network_types
                },
            }
        threshold_counts[str(threshold)] = per_country

    grouped: dict[tuple[str, ...], dict[str, Any]] = {}
    review_flags: list[dict[str, Any]] = []
    for row in rows:
        company_name = row["company_name"] or ""
        asn_org = row["asn_org"] or ""
        company_type = str(row["company_type"] or "unknown")
        asn_type = str(row["asn_type"] or "unknown")
        mobile_flag = str(row["is_mobile"]) if row["is_mobile"] is not None else "unknown"
        datacenter_flag = (
            str(row["is_datacenter"]) if row["is_datacenter"] is not None else "unknown"
        )
        key = (
            row["country_code"], company_name, asn_org, company_type, asn_type,
            row["network_type"], mobile_flag, datacenter_flag,
        )
        group = grouped.setdefault(
            key,
            {
                "country_code": row["country_code"],
                "company_name": company_name or None,
                "asn_org": asn_org or None,
                "company_type": company_type,
                "asn_type": asn_type,
                "network_type": row["network_type"],
                "is_mobile": mobile_flag,
                "is_datacenter": datacenter_flag,
                "nodes": 0,
                "exit_ips": set(),
                "latencies": [],
            },
        )
        group["nodes"] += 1
        if row["exit_ip"]:
            group["exit_ips"].add(row["exit_ip"])
        if row["latency_ms"] is not None:
            group["latencies"].append(row["latency_ms"])

        provider_text = f"{company_name} {asn_org}".upper()
        mobile_signal = any(keyword in provider_text for keyword in MOBILE_ORG_KEYWORDS)
        fixed_broadband_signal = any(
            keyword in provider_text for keyword in RESIDENTIAL_ORG_KEYWORDS
        )
        if (
            row["network_type"] != "mobile"
            and _normalize_optional_bool(row["is_mobile"]) is None
            and mobile_signal
        ):
            review_flags.append(
                {
                    "country_code": row["country_code"],
                    "flag": "mobile_keyword_not_reflected_in_classification",
                    "company_name": row["company_name"],
                    "asn_org": row["asn_org"],
                    "network_type": row["network_type"],
                    "latency_ms": row["latency_ms"],
                }
            )
        if row["network_type"] == "unknown" and fixed_broadband_signal:
            review_flags.append(
                {
                    "country_code": row["country_code"],
                    "flag": "fixed_broadband_keyword_but_classified_unknown",
                    "company_name": row["company_name"],
                    "asn_org": row["asn_org"],
                    "network_type": row["network_type"],
                    "latency_ms": row["latency_ms"],
                }
            )

    organizations = []
    for group in grouped.values():
        latencies = group.pop("latencies")
        exit_ips = group.pop("exit_ips")
        group["unique_exit_ips"] = len(exit_ips)
        group["min_latency_ms"] = min(latencies) if latencies else None
        group["max_latency_ms"] = max(latencies) if latencies else None
        group["within_thresholds"] = {
            str(threshold): sum(1 for latency in latencies if latency <= threshold)
            for threshold in thresholds_ms
        }
        organizations.append(group)
    organizations.sort(
        key=lambda item: (
            item["country_code"], -item["nodes"],
            item["company_name"] or "", item["asn_org"] or "",
        )
    )

    return {
        "schema_version": 1,
        "mode": "diagnostic_only",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "thresholds_ms": list(thresholds_ms),
        "export_policy": {
            "hard_max_latency_ms": OWNER_MAX_EXPORT_LATENCY_MS,
            "latency_relaxation": "NOT_AUTHORIZED",
            "diagnostic_thresholds_do_not_change_export_eligibility": True,
        },
        "publication": "NOT_RUN",
        "worker_deployment": "NOT_TOUCHED",
        "pages_deployment": "NOT_RUN",
        "overall": {
            "checked_nodes": len(results),
            "successful_nodes": len(successful),
            "successful_nodes_missing_exit_metadata": missing_exit_metadata,
            "successful_nodes_missing_country_metadata": missing_country_metadata,
            "target_country_success_nodes": len(rows),
            "target_country_unique_exit_ips": _diagnostic_ip_count(rows),
            "all_exit_countries": dict(sorted(all_exit_countries.items())),
        },
        "target_country_summary": country_summary,
        "threshold_counts": threshold_counts,
        "organizations": organizations,
        "review_flags": review_flags,
    }


def build_ip_api_targets(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build a minimal, deduplicated list of public target-country exit IPs for one diagnostic lookup."""
    target_countries = {"HK", "JP", "SG", "US"}
    targets: dict[str, dict[str, Any]] = {}

    for result in results:
        if not result.get("success"):
            continue
        exit_info = result.get("exit")
        if not isinstance(exit_info, dict):
            continue

        country_code = str(exit_info.get("country_code") or "").strip().upper()
        if country_code not in target_countries:
            continue

        query = str(exit_info.get("ip") or "").strip()
        try:
            address = ipaddress.ip_address(query)
        except ValueError:
            continue
        if not address.is_global:
            continue

        latency = _diagnostic_latency(result.get("latency_ms"))
        network_type = str(
            result.get("network_type") or result.get("residential") or "unknown"
        ).strip().lower()
        if network_type not in {"residential", "mobile", "datacenter", "unknown"}:
            network_type = "unknown"

        candidate = {
            "query": query,
            "iplocate_country_code": country_code,
            "iplocate_network_type": network_type,
            "iplocate_is_mobile": exit_info.get("is_mobile"),
            "iplocate_is_datacenter": exit_info.get("is_datacenter"),
            "iplocate_company_name": str(exit_info.get("company_name") or "").strip() or None,
            "iplocate_asn_org": str(exit_info.get("asn_org") or "").strip() or None,
            "sample_latency_ms": latency,
        }
        existing = targets.get(query)
        if existing is None:
            targets[query] = candidate
            continue

        if latency is not None and (
            existing["sample_latency_ms"] is None
            or latency < existing["sample_latency_ms"]
        ):
            existing["sample_latency_ms"] = latency
        if existing["iplocate_country_code"] != country_code:
            existing["country_code_conflict"] = True
        if existing["iplocate_network_type"] != network_type:
            existing["network_type_conflict"] = True

    return sorted(
        targets.values(),
        key=lambda item: (
            ipaddress.ip_address(item["query"]).version,
            ipaddress.ip_address(item["query"]).packed,
        ),
    )


def write_ip_api_targets(results: list[dict[str, Any]], output_dir: str) -> tuple[str, int]:
    """Write IP-API lookup context; only the query IPs are sent to the third party."""
    targets = build_ip_api_targets(results)
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "ip-api-targets.json")
    document = {
        "schema_version": 1,
        "mode": "diagnostic_only",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "target_count": len(targets),
        "targets": targets,
    }
    atomic_write_text(
        path,
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
    )
    return path, len(targets)


def render_exit_diagnostics_markdown(diagnostics: dict[str, Any]) -> str:
    def cell(value: Any) -> str:
        return str(value if value is not None else "—").replace("|", "\\|").replace("\n", " ")

    lines = [
        "# GATE-R2 live exit diagnostics",
        "",
        f"- Generated: {diagnostics['generated_at']}",
        "- Mode: diagnostic-only; no subscription export or publication",
        "- Cloudflare Worker deployment: not touched",
        "- GitHub Pages deployment: not run",
        "- Formal export latency hard ceiling: 1,500 ms (unchanged)",
        "- 2,000 ms and 2,500 ms figures are diagnostic counts only, not export approval",
        "",
        "## Overall",
        "",
        f"- Checked nodes: {diagnostics['overall']['checked_nodes']}",
        f"- Successful nodes: {diagnostics['overall']['successful_nodes']}",
        f"- Successful nodes missing exit metadata: {diagnostics['overall']['successful_nodes_missing_exit_metadata']}",
        f"- Successful nodes missing country metadata: {diagnostics['overall']['successful_nodes_missing_country_metadata']}",
        f"- Target-country successful node records: {diagnostics['overall']['target_country_success_nodes']}",
        f"- Target-country unique exit IPs: {diagnostics['overall']['target_country_unique_exit_ips']}",
        f"- Exit countries: {cell(diagnostics['overall']['all_exit_countries'])}",
        "",
        "## Target countries and network classifications",
        "",
        "| Country | Successful nodes | Unique exit IPs | Residential | Mobile | Datacenter | Unknown | Fastest latency |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for country_code, summary in diagnostics["target_country_summary"].items():
        counts = summary["network_types"]
        lines.append(
            f"| {country_code} | {summary['success_nodes']} | {summary['unique_exit_ips']} "
            f"| {counts['residential']} | {counts['mobile']} | {counts['datacenter']} "
            f"| {counts['unknown']} | {cell(summary['min_latency_ms'])} ms |"
        )

    lines.extend(
        [
            "",
            "## Latency thresholds — diagnostic only",
            "",
            "| Threshold | Country | All nodes (unique IPs) | Residential | Mobile | Datacenter | Unknown |",
            "| ---: | :--- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for threshold, countries in diagnostics["threshold_counts"].items():
        for country_code, counts in countries.items():
            def count_cell(value: dict[str, int]) -> str:
                return f"{value['nodes']} ({value['unique_exit_ips']})"

            lines.append(
                f"| ≤{threshold} ms | {country_code} | {count_cell(counts['all'])} "
                f"| {count_cell(counts['residential'])} | {count_cell(counts['mobile'])} "
                f"| {count_cell(counts['datacenter'])} | {count_cell(counts['unknown'])} |"
            )

    lines.extend(
        [
            "",
            "## Provider / ASN evidence",
            "",
            "| Country | Current type | Company name | ASN organization | company.type | asn.type | is_mobile | is_datacenter | Nodes | Unique IPs | Min latency |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: |",
        ]
    )
    for item in diagnostics["organizations"]:
        lines.append(
            f"| {item['country_code']} | {cell(item['network_type'])} "
            f"| {cell(item['company_name'])} | {cell(item['asn_org'])} "
            f"| {cell(item['company_type'])} | {cell(item['asn_type'])} "
            f"| {cell(item['is_mobile'])} | {cell(item['is_datacenter'])} "
            f"| {item['nodes']} | {item['unique_exit_ips']} "
            f"| {cell(item['min_latency_ms'])} ms |"
        )

    lines.extend(
        [
            "",
            "## Classification review flags",
            "",
            "| Country | Flag | Company name | ASN organization | Current type | Latency |",
            "| :--- | :--- | :--- | :--- | :--- | ---: |",
        ]
    )
    for item in diagnostics["review_flags"]:
        lines.append(
            f"| {item['country_code']} | {cell(item['flag'])} "
            f"| {cell(item['company_name'])} | {cell(item['asn_org'])} "
            f"| {cell(item['network_type'])} | {cell(item['latency_ms'])} ms |"
        )
    if not diagnostics["review_flags"]:
        lines.append("| — | No keyword-based review flags | — | — | — | — |")

    return "\n".join(lines) + "\n"


def write_exit_diagnostics(
    diagnostics: dict[str, Any], output_dir: str
) -> tuple[str, str]:
    os.makedirs(output_dir, exist_ok=True)
    json_path = os.path.join(output_dir, "exit-diagnostics.json")
    markdown_path = os.path.join(output_dir, "exit-diagnostics.md")
    atomic_write_text(
        json_path,
        json.dumps(diagnostics, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
    )
    atomic_write_text(markdown_path, render_exit_diagnostics_markdown(diagnostics))
    return json_path, markdown_path


def main() -> None:
    started = time.time()
    try:
        cfg = Config.load()
    except ConfigError as exc:
        die("配置", str(exc))

    # 外部抓取用带重试会话；Worker 检测关闭底层自动重试，严格控制免费额度消耗
    api_session = make_session(pool_size=8, retries=2)
    worker_session = make_session(pool_size=cfg.concurrency, retries=0)

    log("CONFIG", f"检测地址: {cfg.worker_base.rsplit('?', 1)[0]}?sstp=***")
    log(
        "CONFIG",
        f"并发 {cfg.concurrency}, 重试 {cfg.check_retries}, 单节点超时 {cfg.check_timeout}s, "
        f"检测上限 {cfg.max_check_nodes or '不限'}, 优质节点入口倍数 x{cfg.edge_per_node}",
    )

    rows, source = fetch_vpngate(cfg, api_session)
    raw_count = len(rows)
    if raw_count == 0:
        die("VPN GATE", "VPN Gate 返回 0 个原始节点，拒绝生成空结果")

    sstp_nodes = to_sstp_nodes(rows)
    sstp_count = len(sstp_nodes)
    if sstp_count == 0:
        die("VPN GATE", f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点")

    unique_nodes = prioritize(dedupe_nodes(sstp_nodes))
    total_unique = len(unique_nodes)
    if cfg.max_check_nodes > 0 and total_unique > cfg.max_check_nodes:
        unique_nodes = unique_nodes[: cfg.max_check_nodes]
        log(
            "VPN GATE",
            f"合并原始节点 {raw_count}, SSTP {sstp_count}, 双重去重后 {total_unique} "
            f"(按额度上限截取前 {len(unique_nodes)} 个优质候选)",
        )
    else:
        log("VPN GATE", f"合并原始节点 {raw_count}, SSTP {sstp_count}, 双重去重后 {total_unique}")

    log("CLOUDFLARE WORKER", f"提交检测: {len(unique_nodes)}")

    check_started = time.time()
    results, timed_out = check_all(unique_nodes, worker_session, cfg)
    elapsed = time.time() - check_started

    success = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    worker_errors = [r for r in failed if r.get("worker_error")]
    worker_requests = sum(int(r.get("attempts") or 0) for r in results)
    quota_pct = (worker_requests / CF_FREE_DAILY_REQUESTS) * 100

    ratio = len(success) / len(unique_nodes) if unique_nodes else 0.0
    log(
        "CLOUDFLARE WORKER",
        f"成功 {len(success)}, 失败 {len(failed)}（Worker 异常 {len(worker_errors)}）, "
        f"成功率 {ratio:.1%}, 实际消耗 Worker 请求 {worker_requests} 次 "
        f"（占免费日额 {quota_pct:.2f}%）, 用时 {elapsed:.1f}s",
    )
    failure_reasons = summarize_failure_reasons(results)
    if failure_reasons:
        log("FAILURE REASONS", "；".join(f"{reason}: {count}" for reason, count in failure_reasons.items()))
    lookup_warning_reasons = summarize_lookup_warnings(results)
    if lookup_warning_reasons:
        log("IPLOCATE WARNINGS", "；".join(
            f"{reason}: {count}" for reason, count in lookup_warning_reasons.items()
        ))

    if _env_bool("DIAGNOSTIC_ONLY", False):
        diagnostics = build_exit_diagnostics(results)
        diagnostics["run"] = {
            "raw_nodes": raw_count,
            "sstp_nodes": sstp_count,
            "failed_nodes": len(failed),
            "success_ratio": round(ratio, 4),
            "worker_errors": len(worker_errors),
            "worker_requests": worker_requests,
            "timed_out": timed_out,
            "failure_reasons": failure_reasons,
            "lookup_warning_reasons": lookup_warning_reasons,
            "duration_s": round(elapsed, 1),
        }
        output_dir = os.environ.get("DIAGNOSTIC_DIR", "diagnostics").strip() or "diagnostics"
        json_path, markdown_path = write_exit_diagnostics(diagnostics, output_dir)
        ip_api_targets_path, ip_api_target_count = write_ip_api_targets(results, output_dir)
        log(
            "DIAGNOSTIC",
            f"目标地区成功节点 {diagnostics['overall']['target_country_success_nodes']}, "
            f"唯一出口 IP {diagnostics['overall']['target_country_unique_exit_ips']}",
        )
        log(
            "DIAGNOSTIC",
            f"IP-API 单次批量核验目标 {ip_api_target_count} 个唯一公网出口 IP "
            f"（仅写入临时诊断产物）",
        )
        log("DIAGNOSTIC", f"IP-API 目标清单已生成: {_display_path(ip_api_targets_path)}")
        log("DIAGNOSTIC", f"报告已生成: {_display_path(json_path)}")
        log("DIAGNOSTIC", f"报告已生成: {_display_path(markdown_path)}")
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
        if summary_path:
            summary_lines = [
                "## GATE-R2 diagnostic-only scan",
                "",
                f"- Checked: {len(results)}; successful: {len(success)}; failed: {len(failed)}",
                f"- Target-country successful nodes: {diagnostics['overall']['target_country_success_nodes']}",
                f"- Target-country unique exit IPs: {diagnostics['overall']['target_country_unique_exit_ips']}",
                "- Diagnostic thresholds: 1,500 / 2,000 / 2,500 ms",
                "- Formal export hard ceiling: 1,500 ms (unchanged)",
                "- Subscription export: NOT RUN",
                "- Pages deployment: NOT RUN",
                "- Worker deployment: NOT TOUCHED",
                "",
            ]
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write("\n".join(summary_lines))
        return

    if unique_nodes and not success and len(worker_errors) == len(unique_nodes):
        die("CLOUDFLARE WORKER", "检测 Worker 全部请求异常，本次不发布（保留上一次产物）")

    if unique_nodes and not success:
        die("RESULT", "所有节点检测失败，本次不发布（保留上一次产物）")

    enforce_min_success_ratio(len(success), len(unique_nodes), cfg.min_success_ratio)

    edge_hosts, edge_total = resolve_edge_hosts(cfg, api_session)
    edge_alive = len(edge_hosts)

    worker_host = urlsplit(cfg.worker_base).netloc or "unknown"
    data = build_outputs(
        results=results,
        raw_count=raw_count,
        sstp_count=sstp_count,
        source=source,
        worker_host=worker_host,
        duration_s=time.time() - started,
        timed_out=timed_out,
        edge_total=edge_total,
        edge_alive=edge_alive,
        worker_requests=worker_requests,
    )

    data_path, html_path, nodes_path, nodes_text = write_outputs(data, cfg, edge_hosts)
    nodes_count = len([line for line in nodes_text.splitlines() if line.strip()])
    log("RESULT", f"可用出口 {data['stats']['success']}, 国家/地区 {data['stats']['countries']}, nodes.txt {nodes_count} 行")
    log("WEBSITE", f"生成 {_display_path(data_path)}")
    log("WEBSITE", f"生成 {_display_path(html_path)}")
    log("WEBSITE", f"生成 {_display_path(nodes_path)}")
    log("USAGE", f"把 {cfg.nodes_url} 填入 edgetunnel 后台「自定义优选 IP」")
    write_step_summary(data, nodes_count, cfg)
    log("WEBSITE", "完成（GitHub Pages 部署由 workflow 执行）")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        die("INTERRUPT", "已被中断")
    except Exception as exc:  # noqa: BLE001
        die("FATAL", f"程序异常: {type(exc).__name__}: {exc}")
