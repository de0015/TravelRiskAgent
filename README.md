---
title: OSINT Threat Analyst
colorFrom: indigo
colorTo: blue
sdk: gradio
sdk_version: 5.23.0
app_file: app.py
pinned: false
license: apache-2.0
Live Link: https://huggingface.co/spaces/Firemedic15/OSINTTool
tags:
  - osint
  - security
  - geopolitics
  - threat-intelligence
  - agentic
  - smolagents
  - conflict-analysis
  - nlp
---

# 🌐 OSINT Threat Analyst

> **AI-powered travel intelligence. Know before you go.**

An agentic open-source intelligence (OSINT) tool that autonomously researches conflict and security conditions in any region — and synthesizes them into a structured, human-readable threat assessment.

**[▶ Try it live on HuggingFace Spaces](https://huggingface.co/spaces/Firemedic15/OSINTTool)**

---

## What Problem Does This Solve?

Traveling internationally — or making decisions that depend on ground-level security conditions abroad — is hard to do well. The information you need is scattered across hundreds of sources: government advisories, news wires, conflict databases, NGO reports, and geopolitical analysis. Reading all of it manually takes hours and requires expertise most people don't have.

This tool acts like a **dedicated intelligence analyst** you can query on demand. Type a country or region, and it autonomously:

1. Pulls structured conflict event data from a global armed conflict database (ACLED)
2. Scans multiple open-source news and analysis feeds in real time
3. Fuses those two data streams together
4. Produces a structured threat brief — with a severity rating, confidence level, key findings, escalation indicators, and items to watch

Think of it like the difference between *Googling for weather* and *getting a detailed meteorologist's forecast*. You could piece it together yourself, but the analyst does it faster, more systematically, and shows their work.

---

## Who Is This For?

| User | Use Case |
|------|----------|
| 🧳 International travelers | Understanding security conditions before and during trips |
| 📰 Journalists & researchers | Rapid regional backgrounding |
| 🏢 Security professionals | Prototype agentic analyst workflows |
| 🎓 Students & academics | Studying open-source intelligence methods |

> ⚠️ **Important:** This tool is for **situational awareness and research only**. It is AI-generated from open sources and should **not** replace professional security assessments, government travel advisories, or verified intelligence for high-risk operational decisions. Always cross-reference with official sources.

---

## How It Works

### The Agentic Loop — The "Think → Act → Synthesize" Cycle

Most search tools are passive — you ask, they return a list of links. This tool uses an **agentic loop**, which means the AI actively decides *which tools to use*, *in what order*, and *how to combine the results*. Think of it like the difference between handing someone a library card versus hiring a research assistant.

Here's what happens when you submit a query:

```
User Query: "Security situation in northern Mali"
         │
         ▼
┌─────────────────────────────────────┐
│         AGENT (Qwen 72B LLM)        │
│  "What tools do I need to call?     │
│   What data should I prioritize?"   │
└──────────────┬──────────────────────┘
               │ autonomous tool selection
       ┌───────┴────────┐
       ▼                ▼
┌─────────────┐  ┌──────────────────┐
│  ACLED API  │  │  RSS News Feeds  │
│  (structured│  │  (unstructured   │
│  conflict   │  │  open-source     │
│  events)    │  │  reporting)      │
└──────┬──────┘  └────────┬─────────┘
       │                  │
       └────────┬─────────┘
                ▼
     Multi-source data fusion
                │
                ▼
┌───────────────────────────────┐
│      STRUCTURED THREAT BRIEF  │
│  • Severity rating            │
│  • Confidence level           │
│  • Key findings               │
│  • Escalation indicators      │
│  • Watch items                │
└───────────────────────────────┘
```

### Why Two Data Sources?

The two sources deliberately cover different dimensions of the same problem — like using both a seismograph *and* eyewitness accounts to understand an earthquake:

- **ACLED** is structured, historical, and precise — it tells you *what happened, where, and how often*, coded by trained analysts across 80+ countries. It's the "hard data" layer.
- **RSS news feeds** are unstructured, real-time, and narrative — they tell you *what people are saying is happening right now*. They're the "soft signal" layer.

Neither is sufficient alone. Recent news without historical context looks like noise. Historical data without current reporting misses emerging crises. Together, they give you a much richer picture.

---

## Data Sources

| Source | Type | What It Contributes |
|--------|------|---------------------|
| [ACLED](https://acleddata.com) | Structured conflict event database | Verified incident records: dates, locations, actor types, fatality counts — 80+ countries |
| Reuters, BBC, Al Jazeera | Major wire/broadcast news RSS | Breaking events, broad regional coverage |
| Bellingcat | OSINT investigative journalism RSS | Ground-truth verification, conflict-specific deep dives |
| International Crisis Group | Policy analysis RSS | Long-form conflict context and trend analysis |
| UN News | Humanitarian/policy RSS | Displacement, aid operations, institutional response |
| Foreign Policy | Geopolitical analysis RSS | Strategic framing, great-power dimensions |

---

## Output: What You Get

Each analysis produces two outputs:

**1. Rendered Threat Brief (HTML)**
A human-readable structured report containing:
- **Severity** — Overall threat level for the queried region
- **Confidence** — How much quality data was available to support the assessment
- **Key Findings** — The most significant developments from fused sources
- **Escalation Indicators** — Signs that conditions may worsen
- **Watch Items** — Specific actors, locations, or dynamics to monitor

**2. Agent Trace (Transparent Reasoning)**
A step-by-step log of which tools the agent called, in what order, and what it retrieved. This is the "show your work" layer — critical for analysts who need to understand *why* the system reached a conclusion, not just *what* it concluded.

---

## Technical Architecture

```
app.py              — Gradio UI, query handling, output rendering
tools.py            — ACLED API tool, RSS ingestion tool, RSS_FEED_REGISTRY
agent configuration — ToolCallingAgent (smolagents) + Qwen2.5-72B via HF Inference API
```

### Key Design Decisions

**Why `smolagents`?**
HuggingFace's `smolagents` framework makes the tool-calling loop explicit and auditable. The agent decides autonomously which tools to call based on the query — this is not a hardcoded pipeline.

**Why Qwen2.5-72B?**
It's available free via the HuggingFace Inference API, has strong multilingual capabilities (useful for non-English sources), and performs well on structured synthesis tasks.

**Why structured output schema?**
Producing a *typed* threat brief (fields with defined meanings) rather than a freeform paragraph makes the output machine-readable. This enables downstream automation — feeding assessments into dashboards, alert systems, or comparative analysis workflows.

---

## Self-Hosting & Setup

To run your own instance (e.g., on HuggingFace Spaces or locally):

**Required Secrets / Environment Variables:**

```
ACLED_API_KEY   — Register free at https://developer.acleddata.com
ACLED_EMAIL     — Email used for ACLED registration
HF_TOKEN        — Auto-injected in HuggingFace Spaces; set manually if running locally
```

**Local Installation:**

```bash
git clone https://huggingface.co/spaces/Firemedic15/OSINTTool
cd OSINTTool
pip install -r requirements.txt
# Set environment variables, then:
python app.py
```

---

## Extending the Tool

### Adding New RSS Sources

Open `tools.py` and add entries to `RSS_FEED_REGISTRY`:

```python
RSS_FEED_REGISTRY["your_source_name"] = "https://example.com/feed.xml"
```

This is the fastest way to expand coverage — adding regional outlets, local-language feeds, or specialized security sources.

### Adding New Tools (GDELT, Twitter/X, Telegram, etc.)

Any Python function decorated with `@tool` and passed to `ToolCallingAgent` becomes available for the agent to call autonomously. Example skeleton:

```python
@tool
def fetch_gdelt_events(country: str) -> str:
    """Fetches GDELT conflict event data for a given country."""
    # your implementation here
    return results
```

The agent will learn to call this tool when relevant based on its docstring — no routing logic required.

---

## Research Context

This tool operationalizes a **context-aware agentic security analyst architecture** being explored in ongoing research on converged physical/cyber security intelligence operations.

The agentic loop pattern demonstrated here — autonomous tool selection, multi-source ingestion, structured synthesis, transparent trace — directly mirrors the design described in supporting academic work on analyst decision-support systems.

Key research contributions this prototype demonstrates:

- **Multi-source fusion** at the structured/unstructured boundary (tabular event data + free-text reporting)
- **Multilingual source integration** via configurable RSS registry (extend to local-language feeds for non-English regions)
- **Structured output schema** enabling downstream automation and machine-readable assessments
- **Transparent reasoning trace** preserving analyst oversight and explainability — the system cannot hide its sources

---

## Stack

| Component | Role |
|-----------|------|
| [`smolagents`](https://github.com/huggingface/smolagents) | Agentic tool-calling framework (HuggingFace-native) |
| [`Qwen/Qwen2.5-72B-Instruct`](https://huggingface.co/Qwen/Qwen2.5-72B-Instruct) | LLM backbone via free HF Inference API |
| [ACLED API](https://acleddata.com) | Armed Conflict Location & Event Data (structured) |
| [Gradio](https://gradio.app) | Web UI framework |

---

## Disclaimer

This tool produces AI-generated assessments derived from open-source data. It is intended for research, situational awareness, and educational purposes only.

- **Not for operational use** without independent verification from qualified security professionals
- **ACLED data** is provided by a third-party organization and is subject to [their terms of use](https://acleddata.com/terms-of-use/)
- **News feed content** is sourced from public RSS feeds and remains subject to original publishers' terms
- Assessments may be incomplete, delayed, or incorrect — no AI system can guarantee accuracy on dynamic real-world events

For life-safety decisions, always consult your government's official travel advisories and qualified security professionals.
