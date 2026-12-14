"""Discovery and need -> tool matching for Quno, from its public catalog.

Quno publishes `GET /v1/catalog` (free): routes, prices and path parameters. There is
no MCP endpoint or /.well-known/x402 on the live service, so the catalog is the
discovery source. A `/openapi.json` also exists but carries no prices.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote as urlquote

from .x402 import X402Error, atomic_to_usd, usd_to_atomic

DEFAULT_BASE = "https://quno-production.up.railway.app"

_PARAM = re.compile(r"\{([^}]+)\}")
_SAFE_VALUE = re.compile(r"^[0-9A-Za-z.,:\-]{1,64}$")


@dataclass(frozen=True)
class Tool:
    method: str
    path: str                      # may contain {placeholders}
    price: int                     # atomic USDC advertised by the catalog
    description: str = ""
    path_params: Tuple[str, ...] = ()

    @property
    def name(self) -> str:
        """Short stable name, e.g. 'weather.zip' for /v1/weather/zip/{zip}."""
        parts = [p for p in self.path.split("/") if p and p != "v1"]
        keep = [p for p in parts if not p.startswith("{") and not re.fullmatch(r"0x[0-9a-fA-F]+", p)]
        return ".".join(keep)

    @property
    def price_usd(self) -> str:
        return atomic_to_usd(self.price)

    def pattern(self) -> "re.Pattern[str]":
        rx = ""
        last = 0
        for m in _PARAM.finditer(self.path):
            rx += re.escape(self.path[last:m.start()]) + "[^/]+"
            last = m.end()
        rx += re.escape(self.path[last:])
        return re.compile("^" + rx + "$")


def parse_catalog(doc: Any) -> List[Tool]:
    """Paid GET routes only. Concrete routes already covered by a template are dropped."""
    if not isinstance(doc, dict) or not isinstance(doc.get("routes"), list):
        raise X402Error("catalog has no routes")
    tools: List[Tool] = []
    for r in doc["routes"]:
        if not isinstance(r, dict) or str(r.get("method", "")).upper() != "GET":
            continue
        path, price = r.get("path"), r.get("price")
        if not isinstance(path, str) or not isinstance(price, str):
            continue
        atomic = usd_to_atomic(price)
        if atomic == 0:
            continue
        params = tuple(r.get("path_params", {}).keys()) if isinstance(r.get("path_params"), dict) else ()
        tools.append(Tool("GET", path, atomic, str(r.get("description", "")), params))
    templates = [t for t in tools if "{" in t.path]
    out = [t for t in tools if "{" in t.path or not any(tp.pattern().match(t.path) for tp in templates)]
    return sorted(out, key=lambda t: t.path)


def parse_catalog_json(raw: bytes) -> List[Tool]:
    try:
        return parse_catalog(json.loads(raw.decode("utf-8")))
    except (ValueError, UnicodeDecodeError):
        raise X402Error("catalog is not JSON") from None


# ---- matching ---------------------------------------------------------
_SYNONYMS = {
    "weather": {"weather", "forecast", "temperature", "rain", "wind", "nws", "noaa", "climate"},
    "space": {"space", "solar", "cme", "donki", "nasa", "flare", "geomagnetic"},
    "satellite": {"satellite", "cubesat", "satnogs", "orbit", "norad"},
    "github": {"github", "repo", "repos", "stars", "repository"},
    "token": {"token", "honeypot", "rug", "scam", "erc20", "erc-20", "contract", "risk", "safety"},
    "market": {"market", "x402", "bazaar", "bots", "buy", "buying", "purchases", "demand", "services"},
    "snapshot": {"snapshot", "combined", "everything", "all"},
}
_STOP = {"the", "a", "an", "for", "in", "of", "to", "me", "my", "i", "need", "get", "want", "show", "what", "is", "are", "on", "and"}

# A few convenience places (the catalog's weather routes need a ZIP or lat,lon).
PLACES = {
    "new bedford": ("zip", "02740"), "boston": ("zip", "02108"), "new york": ("zip", "10001"),
    "nyc": ("zip", "10001"), "san francisco": ("zip", "94103"), "lisbon": ("point", "38.72,-9.14"),
    "london": ("point", "51.51,-0.13"), "tokyo": ("point", "35.68,139.69"),
}


def _tokens(s: str) -> List[str]:
    return [t for t in re.findall(r"[a-z0-9\-]+", s.lower()) if t not in _STOP]


def extract_params(need: str) -> Dict[str, str]:
    """Pull ZIP / lat,lon / Base address out of the need text (explicit values first)."""
    p: Dict[str, str] = {}
    m = re.search(r"\b0x[0-9a-fA-F]{40}\b", need)
    if m:
        p["address"] = m.group(0)
    m = re.search(r"(-?\d{1,2}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)", need)
    if m:
        p["lat,lon"] = "%s,%s" % (m.group(1), m.group(2))
    m = re.search(r"\b(\d{5})\b", need)
    if m:
        p["zip"] = m.group(1)
    low = need.lower()
    for city, (kind, val) in PLACES.items():
        if city in low:
            key = "zip" if kind == "zip" else "lat,lon"
            p.setdefault(key, val)
    return p


@dataclass
class Match:
    tool: Tool
    score: float
    params: Dict[str, str] = field(default_factory=dict)
    missing: Tuple[str, ...] = ()

    @property
    def url_path(self) -> Optional[str]:
        if self.missing:
            return None
        path = self.tool.path
        for name in self.tool.path_params:
            v = self.params[name]
            if not _SAFE_VALUE.match(v):
                raise X402Error("unsafe value for path parameter %r" % name)
            path = path.replace("{" + name + "}", v) if "{" + name + "}" in path else path
        # template written as {lat},{lon} but reported as one param 'lat,lon'
        if "{lat},{lon}" in path and "lat,lon" in self.params:
            path = path.replace("{lat},{lon}", self.params["lat,lon"])
        return urlquote(path, safe="/,:")


def match_need(need: str, tools: List[Tool], params: Optional[Dict[str, str]] = None) -> List[Match]:
    """Rank tools for a free-text need; best first, ties broken by lower price then path."""
    want = set(_tokens(need))
    expanded = set(want)
    for syns in _SYNONYMS.values():
        if want & syns:
            expanded |= syns
    given = dict(extract_params(need))
    given.update(params or {})
    out: List[Match] = []
    for t in tools:
        text = set(_tokens(t.path.replace("/", " ").replace("_", " ") + " " + t.description))
        direct = len(want & text)
        syn = len((expanded - want) & text)
        score = direct * 2.0 + syn * 0.5
        # a supplied parameter that this tool takes is strong evidence
        for pn in t.path_params:
            if pn in given:
                score += 3.0
        if score <= 0:
            continue
        missing = tuple(pn for pn in t.path_params if pn not in given)
        out.append(Match(t, score, {k: v for k, v in given.items() if k in t.path_params}, missing))
    out.sort(key=lambda m: (-m.score, m.tool.price, m.tool.path))
    return out
