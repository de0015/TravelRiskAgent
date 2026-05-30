"""
tools.py — OSINT data source tools for the agentic analyst loop.

Required Space Secrets:
  ACLED_USERNAME  — your myACLED account email (from https://developer.acleddata.com)
  ACLED_PASSWORD  — your myACLED account password
"""

import os
import re
import time
import threading
import feedparser
import requests
from datetime import datetime, timedelta
from smolagents import tool

# ---------------------------------------------------------------------------
# ACLED OAuth 2.0 token cache
# API docs: https://acleddata.com/api-documentation/acled-endpoint
# Auth: password grant flow → Bearer token in Authorization header
# ---------------------------------------------------------------------------

ACLED_TOKEN_URL = "https://acleddata.com/oauth/token"
ACLED_BASE      = "https://acleddata.com/api/acled/read"

_token_cache: dict = {
    "access_token": None,
    "expires_at":   0.0,
    "lock":         threading.Lock(),
}


def _get_acled_token() -> str:
    """
    Return a valid Bearer token, refreshing via OAuth password grant if needed.
    Caches the token so we don't re-auth on every tool call.
    """
    with _token_cache["lock"]:
        now = time.time()
        if _token_cache["access_token"] and now < _token_cache["expires_at"]:
            return _token_cache["access_token"]

        username = os.environ.get("ACLED_USERNAME", "").strip()
        password = os.environ.get("ACLED_PASSWORD", "").strip()

        if not username or not password:
            raise EnvironmentError(
                "ACLED credentials missing. "
                "Add ACLED_USERNAME and ACLED_PASSWORD as Space secrets "
                "(Settings → Variables and Secrets). "
                "Register free at https://developer.acleddata.com"
            )

        try:
            resp = requests.post(
                ACLED_TOKEN_URL,
                data={
                    "grant_type": "password",
                    "client_id":  "acled",
                    "username":   username,
                    "password":   password,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=20,
            )
        except requests.RequestException as e:
            raise EnvironmentError(f"ACLED token request failed (network): {e}") from e

        if resp.status_code != 200:
            raise EnvironmentError(
                f"ACLED token request failed (HTTP {resp.status_code}): {resp.text[:300]}"
            )

        try:
            token_data = resp.json()
        except ValueError:
            raise EnvironmentError(f"ACLED token response not JSON: {resp.text[:300]}")

        access_token = token_data.get("access_token")
        if not access_token:
            raise EnvironmentError(
                f"ACLED token response missing 'access_token'. Got: {token_data}"
            )

        expires_in = token_data.get("expires_in", 86400)
        _token_cache["access_token"] = access_token
        _token_cache["expires_at"]   = now + int(expires_in) - 300   # refresh 5 min early
        return access_token


def _strip_html(text: str) -> str:
    """Remove HTML tags and clean up whitespace."""
    clean = re.sub(r"<[^>]+>", " ", text)
    clean = re.sub(r"\s+", " ", clean)
    return clean.strip()


# ---------------------------------------------------------------------------
# ACLED Tool
# ---------------------------------------------------------------------------

@tool
def fetch_acled_events(country: str, days_back: int = 14, limit: int = 15) -> str:
    """
    Fetches recent armed conflict events from ACLED for a given country.
    Returns dates, locations, actor names, event types, and fatality counts.

    Args:
        country: Country name to query (e.g. 'Sudan', 'Ukraine', 'Mexico').
        days_back: How many days back to search (default 14).
        limit: Maximum number of events to return (default 25, max 50).
    """
    try:
        token = _get_acled_token()
    except EnvironmentError as e:
        return f"[ACLED] Auth error: {e}"

    since = (datetime.utcnow() - timedelta(days=days_back)).strftime("%Y-%m-%d")

    params = {
        "country":          country,
        "event_date":       since,
        "event_date_where": ">=",
        "limit":            min(limit, 50),
        "fields":           "event_date|event_type|sub_event_type|actor1|actor2|location|admin1|fatalities|notes",
        "_format":          "json",
    }

    headers = {"Authorization": f"Bearer {token}"}

    try:
        resp = requests.get(ACLED_BASE, params=params, headers=headers, timeout=20)
    except requests.RequestException as e:
        return f"[ACLED] Request failed (network): {e}"

    # Surface any non-200 HTTP status before trying to parse JSON
    if resp.status_code != 200:
        return f"[ACLED] HTTP {resp.status_code}: {resp.text[:300]}"

    try:
        data = resp.json()
    except ValueError:
        return f"[ACLED] Could not parse response as JSON. Raw: {resp.text[:300]}"

    api_status = data.get("status")
    if api_status != 200:
        msg = data.get("error") or data.get("message") or str(data)[:300]
        return f"[ACLED] API status {api_status}: {msg}"

    events = data.get("data", [])
    if not events:
        return f"[ACLED] No events found for '{country}' in the last {days_back} days."

    lines = [f"[ACLED] {len(events)} events in {country} (last {days_back} days):\n"]
    total_fatalities = 0

    for ev in events:
        fatalities = int(ev.get("fatalities") or 0)
        total_fatalities += fatalities
        actor2_str = f" vs {ev['actor2']}" if ev.get("actor2") else ""
        lines.append(
            f"* {ev.get('event_date', '?')} | {ev.get('event_type', '?')} / {ev.get('sub_event_type', '')} | "
            f"{ev.get('location', '?')}, {ev.get('admin1', '?')} | "
            f"{ev.get('actor1', '?')}{actor2_str} | "
            f"Fatalities: {fatalities} | "
            f"Notes: {str(ev.get('notes', ''))[:80]}"
        )

    lines.append(f"\nTotal reported fatalities: {total_fatalities}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# RSS Tool — returns structured JSON-like records for report inclusion
# ---------------------------------------------------------------------------

RSS_FEED_REGISTRY = {
    # Verified working as of 2026-05

    # --- General world news ---
    "bbc_world":       "https://feeds.bbci.co.uk/news/world/rss.xml",
    "al_jazeera":      "https://www.aljazeera.com/xml/rss/all.xml",
    "france24":        "https://www.france24.com/en/rss",
    "euronews":        "https://feeds.feedburner.com/euronews/en/news/",
    "npr_world":       "https://feeds.npr.org/1004/rss.xml",
    "sky_news":        "https://feeds.skynews.com/feeds/rss/world.xml",
    "un_news":         "https://news.un.org/feed/subscribe/en/news/all/rss.xml",
    "ibt":             "https://www.ibtimes.com/rss",

    # --- Regional: Middle East ---
    "middle_east_eye": "https://www.middleeasteye.net/rss",
    "al_monitor":      "https://www.almonitor.com/rss",
    "arab_news":       "https://www.arabnews.com/rss.xml",

    # --- Regional: Africa ---
    "allafrica":       "https://allafrica.com/tools/headlines/rdf/latest/headlines.rdf",

    # --- Regional: Asia-Pacific ---
    "radio_free_asia": "https://www.rfa.org/english/rss2.xml",
    "scmp":            "https://www.scmp.com/rss/91/feed",

    # --- Regional: South Asia ---
    "dawn":            "https://www.dawn.com/feeds/home",

    # --- Regional: Russia / Eastern Europe ---
    "moscow_times":    "https://www.themoscowtimes.com/rss/news",

    # --- OSINT / investigative ---
    "bellingcat":      "https://www.bellingcat.com/feed/",
    "the_intercept":   "https://theintercept.com/feed/?rss",
    "occrp":           "https://www.occrp.org/en/component/rssfeed/index.xml",

    # --- Policy / security analysis ---
    "crisis_group":    "https://www.crisisgroup.org/rss.xml",
    "war_on_rocks":    "https://warontherocks.com/feed/",
    "just_security":   "https://www.justsecurity.org/feed/",
    "defense_one":     "https://www.defenseone.com/rss/all/",
    "cipher_brief":    "https://www.thecipherbrief.com/feed",
    "stimson":         "https://www.stimson.org/feed/",

    # --- Human rights ---
    "hrw":             "https://www.hrw.org/rss.xml",
    "amnesty":         "https://www.amnesty.org/en/feed/",
}

SCAN_LIMIT = 20   # Max entries scanned per feed — keeps LLM context manageable

# Signal words that bump an article to "notable"
NOTABLE_SIGNALS = [
    "killed", "dead", "deaths", "fatalities", "massacre", "attack", "attacked",
    "explosion", "bomb", "bombing", "shooting", "gunfire", "clash", "clashes",
    "offensive", "invasion", "coup", "crisis", "emergency", "arrest", "arrested",
    "protest", "riot", "siege", "hostage", "kidnap", "cartel", "militia",
    "sanctions", "airstrike", "drone", "ceasefire", "peace", "agreement",
    "earthquake", "flood", "disaster", "outbreak", "epidemic",
]


def _is_notable(title: str, summary: str) -> bool:
    """Returns True if the article contains high-signal security/conflict language."""
    text = (title + " " + summary).lower()
    return any(signal in text for signal in NOTABLE_SIGNALS)


@tool
def fetch_rss_headlines(
    topic: str,
    sources: str = "bbc_world,al_jazeera,france24",
    max_articles: int = 10,
) -> str:
    """
    Fetches recent RSS news headlines related to a topic or region.
    Returns structured article records including title, source, date, summary,
    URL, and a 'notable' flag for high-signal security/conflict articles.
    The notable flag should be used to select articles for inclusion in the
    final threat brief's news section.

    Args:
        topic: Keyword or region to filter headlines (e.g. 'Mexico', 'Sudan').
               Single keywords work best.
        sources: Comma-separated source keys. Available: reuters_world, bbc_world,
                 al_jazeera, bellingcat, crisis_group, acled_blog, un_news, foreign_policy.
        max_articles: Maximum total articles to return across all sources (default 20).
    """
    # Common country aliases so searches don't miss alternate names in articles
    _ALIASES = {
        "myanmar": ["myanmar", "burma"],
        "burma": ["myanmar", "burma"],
        "ivory coast": ["ivory coast", "côte d'ivoire"],
        "drc": ["drc", "congo", "democratic republic"],
        "car": ["central african republic", "car"],
        "uae": ["uae", "united arab emirates"],
    }

    source_keys = [s.strip() for s in sources.split(",") if s.strip()]
    base_keywords = [w.lower() for w in topic.lower().split() if len(w) > 2]
    topic_lower = topic.lower().strip()
    extra = _ALIASES.get(topic_lower, [])
    keywords = list(dict.fromkeys(base_keywords + extra))  # deduplicate, preserve order
    articles = []
    feed_errors = []

    for key in source_keys:
        if len(articles) >= max_articles:
            break

        url = RSS_FEED_REGISTRY.get(key)
        if not url:
            feed_errors.append(f"Unknown source key: '{key}'")
            continue

        try:
            feed = feedparser.parse(url)
            if feed.bozo and not feed.entries:
                feed_errors.append(f"[{key}] Feed parse error: {feed.bozo_exception}")
                continue
        except Exception as e:
            feed_errors.append(f"[{key}] Exception: {e}")
            continue

        source_name = feed.feed.get("title", key)

        for entry in feed.entries[:SCAN_LIMIT]:
            if len(articles) >= max_articles:
                break

            title     = entry.get("title", "").strip()
            raw_summary = entry.get("summary", entry.get("description", ""))
            summary   = _strip_html(raw_summary)[:150]
            published = entry.get("published", entry.get("updated", ""))
            link      = entry.get("link", "")

            searchable = (title + " " + summary).lower()
            if not any(kw in searchable for kw in keywords):
                continue

            notable = _is_notable(title, summary)

            articles.append({
                "source_key": key,
                "source_name": source_name,
                "published": published,
                "title": title,
                "summary": summary,
                "url": link,
                "notable": notable,
            })

        time.sleep(0.3)

    if not articles:
        err_detail = "; ".join(feed_errors) if feed_errors else "no entries matched"
        return (
            f"[RSS] No articles matched '{topic}'. {err_detail}\n"
            "Tip: Try a shorter single-word keyword (e.g. 'Mexico' not 'Mexico violence')."
        )

    # Format output clearly for the agent
    lines = [f"[RSS] {len(articles)} articles found for '{topic}':\n"]
    notable_count = sum(1 for a in articles if a["notable"])
    lines.append(f"Notable (high-signal) articles: {notable_count} of {len(articles)}\n")

    for i, a in enumerate(articles, 1):
        flag = " *** NOTABLE ***" if a["notable"] else ""
        lines.append(
            f"[{i}] {a['source_name']} | {a['published']}{flag}\n"
            f"  Title: {a['title']}\n"
            f"  Summary: {a['summary']}\n"
            f"  URL: {a['url']}\n"
            f"  Notable: {a['notable']}"
        )

    if feed_errors:
        lines.append("\n--- Feed warnings ---")
        lines.extend(feed_errors)

    return "\n\n".join(lines)


# ---------------------------------------------------------------------------
# US State Department Travel Advisory Tool
# ---------------------------------------------------------------------------

_ADVISORY_API = "https://cadataapi.state.gov/api/TravelAdvisories"

_RISK_KEYWORDS = {
    "crime": "Crime",
    "terrorism": "Terrorism",
    "civil unrest": "Civil Unrest",
    "health": "Health",
    "natural disaster": "Natural Disaster",
    "kidnapping": "Kidnapping",
    "wrongful detention": "Wrongful Detention",
    "piracy": "Piracy",
    "maritime": "Maritime",
}


@tool
def fetch_travel_advisory(country: str) -> str:
    """
    Fetches the current US State Department travel advisory for a country
    using the official State Department data API.
    Returns the advisory level (1–4), risk categories, publication date,
    a plain-text summary, and a link to the full advisory.

    Advisory levels:
      1 = Exercise Normal Precautions
      2 = Exercise Increased Caution
      3 = Reconsider Travel
      4 = Do Not Travel

    Args:
        country: Country name to look up (e.g. 'Sudan', 'Ukraine', 'Haiti').
    """
    try:
        resp = requests.get(_ADVISORY_API, timeout=20)
        resp.raise_for_status()
        advisories = resp.json()
    except requests.RequestException as e:
        return f"[Travel Advisory] Request failed: {e}"
    except ValueError:
        return "[Travel Advisory] Could not parse API response as JSON."

    country_lower = country.lower().strip()

    match = None
    for entry in advisories:
        title = entry.get("Title", "")
        # Title format: "Country Name - Level N: Description"
        dest = title.split(" - Level ")[0].strip()
        if country_lower in dest.lower():
            match = entry
            break

    if not match:
        return (
            f"[Travel Advisory] No advisory found for '{country}'. "
            "Check spelling or try the country's common English name."
        )

    title = match.get("Title", "")
    link = match.get("Link", "")
    published = match.get("Published", match.get("Updated", ""))
    raw_summary = match.get("Summary", "")
    summary = _strip_html(raw_summary)[:250]

    level_match = re.search(r"Level\s+(\d)", title, re.IGNORECASE)
    level_num = level_match.group(1) if level_match else "Unknown"

    summary_lower = summary.lower()
    indicators = [
        label for keyword, label in _RISK_KEYWORDS.items()
        if keyword in summary_lower
    ]

    # Parse ISO timestamp to a readable date
    date_str = published[:10] if published else ""

    lines = [
        f"[Travel Advisory] {title}",
        f"Risk Categories: {', '.join(indicators) if indicators else 'See summary'}",
        f"Published: {date_str}",
        f"Summary: {summary}",
    ]
    if link:
        lines.append(f"Full Advisory: {link}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Helper tool
# ---------------------------------------------------------------------------

@tool
def list_available_sources() -> str:
    """
    Returns a list of all available RSS feed source keys and their URLs.

    Args: None
    """
    lines = ["Available RSS sources:"]
    for key, url in RSS_FEED_REGISTRY.items():
        lines.append(f"  * {key}: {url}")
    lines.append("\nACLED is also available for structured armed conflict event data.")
    return "\n".join(lines)
