"""
export.py — PDF report generation for OSINT Threat Briefs.
"""

import os
import tempfile
from datetime import datetime
from typing import Optional

from fpdf import FPDF

from brief import ThreatBrief
from map_utils import generate_country_map

# ---------------------------------------------------------------------------
# Color maps
# ---------------------------------------------------------------------------

_ADVISORY_COLORS = {
    "1": (39, 174, 96),
    "2": (243, 156, 18),
    "3": (230, 126, 34),
    "4": (192, 57, 43),
}

_SEVERITY_COLORS = {
    "Critical": (192, 57, 43),
    "High":     (230, 126, 34),
    "Medium":   (243, 156, 18),
    "Low":      (39, 174, 96),
    "Minimal":  (127, 140, 141),
}

_CONFIDENCE_COLORS = {
    "High":   (39, 174, 96),
    "Medium": (243, 156, 18),
    "Low":    (231, 76, 60),
}


# ---------------------------------------------------------------------------
# PDF class
# ---------------------------------------------------------------------------

class _BriefPDF(FPDF):
    def header(self):
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(160, 160, 160)
        self.set_x(self.l_margin)
        self.cell(
            self.epw, 6,
            "OSINT THREAT ANALYST  |  AI-generated from open sources  |  Not for operational use without verification.",
            align="C",
            ln=True,
        )
        self.set_draw_color(210, 215, 226)
        self.line(self.l_margin, self.get_y() + 1, self.w - self.r_margin, self.get_y() + 1)
        self.ln(5)

    def footer(self):
        self.set_y(-13)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(160, 160, 160)
        self.set_x(self.l_margin)
        self.cell(self.epw, 6, f"Page {self.page_no()}", align="C")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _safe(text: str) -> str:
    """Replace characters that latin-1 cannot encode so fpdf2 won't error."""
    if not isinstance(text, str):
        text = str(text)
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _reset_x(pdf: FPDF) -> None:
    """Always call this before multi_cell to prevent cursor-drift errors."""
    pdf.set_x(pdf.l_margin)


def _section_heading(pdf: FPDF, title: str) -> None:
    _reset_x(pdf)
    pdf.set_fill_color(240, 243, 248)
    pdf.set_text_color(26, 26, 46)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(pdf.epw, 7, _safe(f"  {title}"), fill=True, ln=True)
    pdf.ln(1)


def _body_text(pdf: FPDF, text: str, line_height: int = 5) -> None:
    _reset_x(pdf)
    pdf.multi_cell(pdf.epw, line_height, _safe(text))


def _bullet_list(pdf: FPDF, items: list) -> None:
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(44, 52, 68)
    if not items:
        pdf.set_font("Helvetica", "I", 9)
        _reset_x(pdf)
        pdf.cell(pdf.epw, 5, "  None identified.", ln=True)
    else:
        for item in items:
            if item and str(item) != "N/A":
                _reset_x(pdf)
                pdf.multi_cell(pdf.epw, 5, _safe(f"  -  {item}"))
    _reset_x(pdf)
    pdf.ln(2)


def _color_badge(pdf: FPDF, label: str, rgb: tuple, x: float, y: float, w: float = 58) -> None:
    pdf.set_fill_color(*rgb)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_xy(x, y)
    pdf.cell(w, 7, _safe(label), fill=True)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def generate_pdf(brief: ThreatBrief) -> str:
    """
    Build a PDF from a ThreatBrief and return the path to the temp file.
    Caller is responsible for cleanup.
    """
    pdf = _BriefPDF()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    # ---- Title ----
    _reset_x(pdf)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(26, 26, 46)
    pdf.cell(pdf.epw, 10, _safe(f"OSINT Threat Brief  -  {brief.country or 'Unknown Country'}"), ln=True)

    _reset_x(pdf)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(110, 110, 120)
    meta = (
        f"{brief.region or 'Unknown region'}   |   Assessment date: {brief.assessment_date or 'N/A'}"
        f"   |   Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}"
    )
    pdf.cell(pdf.epw, 5, _safe(meta), ln=True)
    pdf.ln(4)

    # ---- Severity / Confidence / Fatalities row ----
    badge_y = pdf.get_y()
    sev_rgb  = _SEVERITY_COLORS.get(brief.severity, (150, 150, 150))
    conf_rgb = _CONFIDENCE_COLORS.get(brief.confidence, (150, 150, 150))
    _color_badge(pdf, f"Severity: {brief.severity}", sev_rgb,  pdf.l_margin,      badge_y, w=58)
    _color_badge(pdf, f"Confidence: {brief.confidence}", conf_rgb, pdf.l_margin + 62, badge_y, w=58)

    fat = str(brief.fatalities_reported) if brief.fatalities_reported is not None else "Unknown"
    pdf.set_xy(pdf.l_margin + 124, badge_y)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(80, 80, 90)
    pdf.cell(pdf.epw - 124, 7, _safe(f"Fatalities reported: {fat}"), ln=True)
    _reset_x(pdf)
    pdf.ln(6)

    # ---- Country Map ----
    map_path: Optional[str] = None
    try:
        map_path = generate_country_map(brief.country or "")
    except Exception:
        map_path = None

    if map_path:
        _section_heading(pdf, f"Location Map  —  {brief.country}")
        try:
            # Render at 55% of page width, centred
            map_w = pdf.epw * 0.55
            map_x = pdf.l_margin + (pdf.epw - map_w) / 2
            pdf.image(map_path, x=map_x, w=map_w)
        except Exception:
            pass  # silently skip if image embed fails
        finally:
            try:
                os.unlink(map_path)
            except Exception:
                pass
        _reset_x(pdf)
        pdf.ln(4)
    else:
        _reset_x(pdf)
        pdf.set_font("Helvetica", "I", 8)
        pdf.set_text_color(160, 160, 160)
        pdf.cell(pdf.epw, 5, "Map not available for this location.", ln=True)
        _reset_x(pdf)
        pdf.ln(3)

    # ---- Country Background ----
    if brief.country_summary and brief.country_summary.strip():
        _section_heading(pdf, "Country Background")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(44, 52, 68)
        _body_text(pdf, brief.country_summary)
        pdf.ln(3)

    # ---- U.S. State Dept Travel Advisory (always shown) ----
    _section_heading(pdf, "U.S. State Department Travel Advisory")

    level       = (brief.travel_advisory_level or "").strip()
    level_label = brief.travel_advisory_level_text or (
        f"Level {level}" if level and level != "Unknown" else "Advisory level not retrieved"
    )
    adv_rgb = _ADVISORY_COLORS.get(level, (120, 120, 120))

    _reset_x(pdf)
    pdf.set_fill_color(*adv_rgb)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(pdf.epw, 8, _safe(f"  {level_label}"), fill=True, ln=True)

    _reset_x(pdf)
    pdf.set_text_color(44, 52, 68)
    pdf.set_font("Helvetica", "", 9)

    if brief.travel_advisory_indicators:
        pdf.cell(pdf.epw, 5, _safe(f"Risk categories:  {',  '.join(brief.travel_advisory_indicators)}"), ln=True)
    else:
        pdf.cell(pdf.epw, 5, "Risk categories:  See full advisory for details.", ln=True)

    if brief.travel_advisory_date:
        _reset_x(pdf)
        pdf.cell(pdf.epw, 5, _safe(f"Last updated: {brief.travel_advisory_date}"), ln=True)

    _reset_x(pdf)
    pdf.set_text_color(37, 99, 235)
    advisory_link = brief.travel_advisory_url or "https://travel.state.gov/content/travel/en/traveladvisories/traveladvisories.html"
    pdf.cell(pdf.epw, 5, _safe(f"Source: {advisory_link}"), ln=True)

    _reset_x(pdf)
    pdf.set_text_color(44, 52, 68)
    pdf.ln(4)

    # ---- Embassy / Consulate ----
    if brief.passport_country:
        _section_heading(pdf, f"{brief.passport_country} Embassy / Consulate in {brief.country or 'Destination'}")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(44, 52, 68)

        if brief.embassy_name:
            _reset_x(pdf)
            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(pdf.epw, 5, _safe(brief.embassy_name), ln=True)
            pdf.set_font("Helvetica", "", 9)

        fields = [
            ("Address",        brief.embassy_address),
            ("Main phone",     brief.embassy_phone),
            ("Emergency line", brief.embassy_emergency_phone),
            ("Website",        brief.embassy_website),
        ]
        for label, value in fields:
            if value:
                _reset_x(pdf)
                pdf.set_font("Helvetica", "B", 8)
                pdf.cell(32, 5, _safe(f"{label}:"), ln=False)
                pdf.set_font("Helvetica", "", 8)
                pdf.multi_cell(pdf.epw - 32, 5, _safe(value))

        if brief.embassy_notes:
            _reset_x(pdf)
            pdf.set_font("Helvetica", "I", 8)
            pdf.set_text_color(100, 100, 110)
            pdf.multi_cell(pdf.epw, 5, _safe(brief.embassy_notes))

        _reset_x(pdf)
        pdf.set_font("Helvetica", "I", 7)
        pdf.set_text_color(150, 150, 160)
        pdf.cell(pdf.epw, 4, _safe("Verify contact details before travel - embassy information can change."), ln=True)
        pdf.set_text_color(44, 52, 68)
        pdf.ln(3)

    # ---- Analytical Summary ----
    _section_heading(pdf, "Analytical Summary")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(44, 52, 68)
    _body_text(pdf, brief.narrative_summary or "Not available.")
    pdf.ln(3)

    # ---- Risk Assessment ----
    _reset_x(pdf)
    pdf.set_fill_color(250, 242, 242)
    pdf.set_draw_color(192, 57, 43)
    pdf.set_text_color(192, 57, 43)
    pdf.set_font("Helvetica", "B", 10)
    # Left red rule + shaded heading
    pdf.set_x(pdf.l_margin)
    pdf.cell(3, 7, "", fill=False, ln=False)   # 3pt red left bar
    pdf.set_fill_color(192, 57, 43)
    pdf.cell(3, 7, "", fill=True, ln=False)
    pdf.set_fill_color(250, 242, 242)
    pdf.cell(pdf.epw - 3, 7, _safe("  Risk Assessment"), fill=True, ln=True)
    pdf.ln(1)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(44, 52, 68)
    _body_text(pdf, brief.risk_analysis or "Not available.")
    pdf.set_draw_color(210, 215, 226)   # reset draw colour
    pdf.ln(3)

    # ---- Key Findings ----
    _section_heading(pdf, "Key Findings")
    _bullet_list(pdf, brief.key_findings)

    # ---- Escalation Indicators ----
    _section_heading(pdf, "Escalation Indicators")
    _bullet_list(pdf, brief.indicators_of_escalation)

    # ---- Recent Conflict Events (ACLED) ----
    _section_heading(pdf, f"Recent Conflict Events  ({len(brief.recent_events)} events · ACLED)")
    if brief.recent_events:
        pdf.set_font("Courier", "", 8)
        pdf.set_text_color(44, 52, 68)
        for event in brief.recent_events:
            _reset_x(pdf)
            pdf.multi_cell(pdf.epw, 5, _safe(event))
        _reset_x(pdf)
        pdf.ln(2)
    else:
        _reset_x(pdf)
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(140, 140, 150)
        pdf.cell(pdf.epw, 5, "No ACLED conflict events retrieved.", ln=True)
        _reset_x(pdf)
        pdf.ln(2)

    # ---- Primary Actors / Key Locations ----
    # Rendered as two plain lists rather than side-by-side to avoid cursor-drift bugs
    _section_heading(pdf, "Primary Actors")
    _bullet_list(pdf, brief.primary_actors)

    _section_heading(pdf, "Key Locations")
    _bullet_list(pdf, brief.key_locations)

    # ---- Recent News (RSS feed) ----
    _section_heading(pdf, f"Recent News  ({len(brief.notable_news)} articles)")
    if brief.notable_news:
        for article in brief.notable_news:
            _reset_x(pdf)
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(26, 26, 46)
            pdf.multi_cell(pdf.epw, 5, _safe(article.title or "Untitled"))

            _reset_x(pdf)
            pdf.set_font("Helvetica", "I", 8)
            pdf.set_text_color(110, 110, 120)
            date_short = (article.published or "")[:16]
            pdf.cell(pdf.epw, 4, _safe(f"{article.source}   |   {date_short}"), ln=True)

            _reset_x(pdf)
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(44, 52, 68)
            if article.summary:
                pdf.multi_cell(pdf.epw, 5, _safe(article.summary))

            if article.url:
                _reset_x(pdf)
                pdf.set_font("Helvetica", "I", 8)
                pdf.set_text_color(37, 99, 235)
                # Truncate very long URLs so cell doesn't overflow
                url_display = article.url[:90] + "..." if len(article.url) > 90 else article.url
                pdf.cell(pdf.epw, 4, _safe(url_display), ln=True)

            _reset_x(pdf)
            pdf.set_text_color(44, 52, 68)
            pdf.ln(3)
    else:
        _reset_x(pdf)
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(140, 140, 150)
        pdf.cell(pdf.epw, 5, "No news articles retrieved. Try adding more RSS sources.", ln=True)
        _reset_x(pdf)
        pdf.ln(2)

    # ---- Watch Items ----
    _section_heading(pdf, "Recommended Watch Items")
    _bullet_list(pdf, brief.recommended_watch_items)

    # ---- Sources footer ----
    _reset_x(pdf)
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(140, 140, 150)
    sources = ", ".join(brief.source_types_used) if brief.source_types_used else "N/A"
    pdf.multi_cell(pdf.epw, 4, _safe(f"Sources used: {sources}"))

    # ---- Write to temp file ----
    path = tempfile.mktemp(suffix=".pdf")
    pdf.output(path)
    return path
