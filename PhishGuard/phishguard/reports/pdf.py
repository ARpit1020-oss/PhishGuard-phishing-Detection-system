"""Professional PDF audit report (ReportLab). Every value is taken from the stored scan record."""
from __future__ import annotations

import io
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (BaseDocTemplate, Flowable, Frame, KeepTogether, PageBreak, PageTemplate, Paragraph,
                                Spacer, Table, TableStyle)

from ..utils import fmt_dt, fmt_duration, STATUS_META

NAVY, BLUE, INK, MUTED, LINE = colors.HexColor("#0b1730"), colors.HexColor("#2563eb"), colors.HexColor("#0f172a"), colors.HexColor("#64748b"), colors.HexColor("#cbd5e1")
SEV_COL = {"critical": "#991b1b", "high": "#dc2626", "medium": "#d97706", "low": "#2563eb", "info": "#64748b"}
W = A4[0] - 36 * mm


def _txt(v, n=None):
    s = "-" if v in (None, "") else str(v)
    s = s.encode("latin-1", "replace").decode("latin-1")     # core PDF fonts are Latin-1
    if n and len(s) > n:
        s = s[: n - 1] + "..."
    return escape(s)


class _Numbered(rl_canvas.Canvas):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._saved = []

    def showPage(self):
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        n = len(self._saved)
        for st in self._saved:
            self.__dict__.update(st)
            self.setFont("Helvetica", 8)
            self.setFillColor(MUTED)
            self.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {self._pageNumber} of {n}")
            super().showPage()
        super().save()


class RiskMeter(Flowable):
    def __init__(self, score, color, width=W, height=20 * mm):
        super().__init__()
        self.score, self.color, self.width, self.height = score, colors.HexColor(color), width, height

    def draw(self):
        c, w = self.canv, self.width
        c.setFont("Helvetica-Bold", 8)
        c.setFillColor(MUTED)
        y = 6 * mm
        segs = [(0, 35, "#22c55e"), (35, 65, "#f59e0b"), (65, 100, "#ef4444")]
        for a, b, col in segs:
            c.setFillColor(colors.HexColor(col))
            c.rect(w * a / 100, y, w * (b - a) / 100, 5 * mm, stroke=0, fill=1)
        c.setFillColor(MUTED)
        for v in (0, 35, 65, 100):
            c.drawCentredString(w * v / 100, y - 3.5 * mm, str(v))
        x = w * self.score / 100
        c.setFillColor(INK)
        p = c.beginPath()
        p.moveTo(x, y + 5 * mm)
        p.lineTo(x - 2.2 * mm, y + 9.5 * mm)
        p.lineTo(x + 2.2 * mm, y + 9.5 * mm)
        p.close()
        c.drawPath(p, fill=1, stroke=0)
        c.setFont("Helvetica-Bold", 9)
        c.drawCentredString(min(max(x, 8 * mm), w - 8 * mm), y + 11 * mm, f"Risk {self.score}/100")


def _styles():
    ss = getSampleStyleSheet()
    return {
        "h1": ParagraphStyle("h1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=15, textColor=NAVY, spaceBefore=10, spaceAfter=4),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=10.5, textColor=BLUE, spaceBefore=8, spaceAfter=3),
        "p": ParagraphStyle("p", parent=ss["BodyText"], fontName="Helvetica", fontSize=9, leading=12.5, textColor=INK, alignment=TA_LEFT),
        "small": ParagraphStyle("small", parent=ss["BodyText"], fontName="Helvetica", fontSize=7.5, leading=10, textColor=MUTED),
        "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8.3, leading=10.8, textColor=INK),
        "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=8.3, leading=10.8, textColor=INK),
        "head": ParagraphStyle("head", fontName="Helvetica-Bold", fontSize=8.3, leading=10.8, textColor=colors.white),
        "bullet": ParagraphStyle("bullet", fontName="Helvetica", fontSize=9, leading=12.5, textColor=INK, leftIndent=10, bulletIndent=0),
    }


def _kv(rows, S, w1=45 * mm):
    data = [[Paragraph(_txt(k), S["cellb"]), Paragraph(_txt(v), S["cell"])] for k, v in rows]
    t = Table(data, colWidths=[w1, W - w1])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, LINE), ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                           ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    return t


def _grid(header, rows, widths, S, zebra=True):
    data = [[Paragraph(_txt(h), S["head"]) for h in header]] + [[c if isinstance(c, Paragraph) else Paragraph(_txt(c), S["cell"]) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1)
    st = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if zebra:
        st += [("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")])]
    t.setStyle(TableStyle(st))
    return t


def _bullets(items, S):
    return [Paragraph(_txt(i), S["bullet"], bulletText="\u2022") for i in items] or [Paragraph("None identified.", S["p"])]


def _category_chart(inds):
    pts = {}
    for i in inds:
        if i["points"] > 0:
            pts[i["category"]] = pts.get(i["category"], 0) + i["points"]
    if not pts:
        return Paragraph("No rule-based risk points were assigned to any category.", getSampleStyleSheet()["BodyText"])
    cats = list(pts)
    d = Drawing(W, 150)
    bc = VerticalBarChart()
    bc.x, bc.y, bc.width, bc.height = 35, 30, W - 50, 100
    bc.data = [[pts[c] for c in cats]]
    bc.categoryAxis.categoryNames = [c.replace(" ", "\n", 1) for c in cats]
    bc.categoryAxis.labels.fontSize = 7
    bc.categoryAxis.labels.fontName = bc.valueAxis.labels.fontName = bc.barLabels.fontName = "Helvetica"
    bc.valueAxis.valueMin, bc.valueAxis.labels.fontSize = 0, 7
    bc.valueAxis.valueMax = max(max(pts.values()) * 1.2, 10)
    bc.bars[0].fillColor = BLUE
    bc.barLabelFormat = "%d"
    bc.barLabels.fontSize = 7
    bc.barLabels.nudge = 6
    d.add(bc)
    d.add(String(W / 2, 140, "Rule-engine risk points by category", fontName="Helvetica", fontSize=8, textAnchor="middle", fillColor=MUTED))
    return d


def _score_bars(scan):
    d = Drawing(W, 70)
    rows = [("Rule engine", scan.get("rule_score") or 0, "#2563eb"),
            ("ML probability", round((scan.get("ml_probability") or 0) * 100), "#7c3aed"),
            ("Final risk", scan["risk_score"], STATUS_META[scan["status"]]["hex"])]
    bw = W - 90
    for k, (lab, val, col) in enumerate(rows):
        y = 50 - k * 22
        d.add(String(0, y + 3, lab, fontName="Helvetica", fontSize=8, fillColor=INK))
        d.add(Rect(80, y, bw, 11, fillColor=colors.HexColor("#e2e8f0"), strokeColor=None))
        d.add(Rect(80, y, bw * val / 100, 11, fillColor=colors.HexColor(col), strokeColor=None))
        d.add(String(84 + bw * val / 100, y + 3, f"{val}", fontName="Helvetica", fontSize=8, fillColor=INK))
    return d


def build_pdf(scan: dict, generated_at: str) -> bytes:
    S = _styles()
    meta = STATUS_META[scan["status"]]
    d = scan.get("details", {})
    buf = io.BytesIO()

    def page(c, doc):
        c.saveState()
        c.setFillColor(NAVY)
        c.rect(0, A4[1] - 14 * mm, A4[0], 14 * mm, stroke=0, fill=1)
        c.setFillColor(colors.white)
        c.setFont("Helvetica-Bold", 10)
        c.drawString(18 * mm, A4[1] - 9 * mm, "PHISHGUARD")
        c.setFont("Helvetica", 8)
        c.drawString(42 * mm, A4[1] - 9 * mm, "Cybersecurity Investigation Report")
        c.drawRightString(A4[0] - 18 * mm, A4[1] - 9 * mm, f"Scan {scan['scan_id']}")
        c.setStrokeColor(LINE)
        c.line(18 * mm, 15 * mm, A4[0] - 18 * mm, 15 * mm)
        c.setFillColor(MUTED)
        c.setFont("Helvetica", 7.5)
        c.drawString(18 * mm, 10 * mm, f"Generated {fmt_dt(generated_at)}  |  Confidential - for authorised security use")
        if scan.get("is_sample"):
            c.setFillColor(colors.HexColor("#f59e0b"))
            c.setFont("Helvetica-Bold", 8)
            c.drawCentredString(A4[0] / 2, 18 * mm, "SAMPLE DATA - illustrative record, not a real investigation")
        c.restoreState()

    doc = BaseDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=22 * mm, bottomMargin=22 * mm,
                          title=f"PhishGuard Audit Report {scan['scan_id']}", author="PhishGuard", subject="URL security audit")
    doc.addPageTemplates([PageTemplate(id="p", frames=[Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="f")], onPage=page)])

    el = [Paragraph("URL Security Audit Report", ParagraphStyle("t", fontName="Helvetica-Bold", fontSize=22, leading=28, textColor=NAVY, spaceAfter=4)),
          Paragraph("Automated phishing &amp; malicious-website analysis", S["small"]), Spacer(1, 6)]
    def lab(t):
        return Paragraph(t, ParagraphStyle("bl", fontName="Helvetica", fontSize=8, leading=10, textColor=colors.white))

    def big(t):
        return Paragraph(t, ParagraphStyle("bb", fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=colors.white))
    banner = Table([[[big(meta["label"]), lab(meta["text"])], [lab("Risk score"), big(f'{scan["risk_score"]}/100')], [lab("Confidence"), big(f'{scan["confidence"]}%')]]],
                   colWidths=[W * 0.5, W * 0.25, W * 0.25], rowHeights=[18 * mm])
    banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(meta["hex"])), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 8)]))
    el += [banner, Spacer(1, 4), RiskMeter(scan["risk_score"], meta["hex"]), Spacer(1, 2)]

    # A
    el += [Paragraph("A. Scan Information", S["h1"]), _kv([
        ("Scan ID", scan["scan_id"]), ("Website URL", scan["normalized_url"]), ("Submitted as", scan["url"]),
        ("Scan date", fmt_dt(scan["completed_at"], with_tz=False)[:10]), ("Scan time", fmt_dt(scan["completed_at"])[11:]),
        ("IP address", scan.get("ip_address") or "Not available (host did not resolve)"), ("Domain name", scan["domain"]),
        ("Registered domain", scan.get("registered_domain")), ("Final security status", f"{scan['status']} - {meta['text']}"),
        ("Scan duration", fmt_duration(scan.get("duration_ms")))], S)]

    # B
    el += [Paragraph("B. Executive Summary", S["h1"]), Paragraph(_txt(scan["summary"]), S["p"]), Spacer(1, 4), _score_bars(scan)]
    el += [Paragraph("Main security concerns", S["h2"])] + _bullets([f"[{i['severity'].upper()}] {i['title']}" for i in scan["indicators"] if i["points"] > 0][:6] or ["No rule-based concerns were recorded."], S)
    el += [Paragraph(f"Confidence note: the {scan['confidence']}% figure is a heuristic derived from score distance, agreement between the rule engine and ML model, and the share of checks that completed ({round((scan.get('coverage') or 0) * 100)}%). It is not a calibrated probability.", S["small"])]

    # C
    p = d.get("parsed", {})
    el += [PageBreak(), Paragraph("C. Detailed Technical Analysis", S["h1"])]
    ml = d.get("ml", {})
    el += [Paragraph("C1. URL structure", S["h2"]), _kv([
        ("Scheme", p.get("scheme")), ("Host", p.get("host")), ("Registered domain", p.get("registered_domain")), ("Subdomain", p.get("subdomain") or "none"),
        ("TLD / suffix", p.get("suffix") or "n/a"), ("Port", p.get("port") or "default"), ("Path", p.get("path")), ("Query", p.get("query") or "none"),
        ("URL length", f"{len(scan['normalized_url'])} characters"), ("Host is IP address", "yes" if p.get("is_ip") else "no"),
        ("Credentials ('@') in URL", "yes" if p.get("userinfo") else "no")], S)]
    dns = d.get("dns", {})
    el += [Paragraph("C2. DNS records &amp; IP information", S["h2"]), _kv([
        ("Lookup status", dns.get("status")), ("IPv4 (A)", ", ".join(dns.get("ipv4") or []) or "none"), ("IPv6 (AAAA)", ", ".join(dns.get("ipv6") or []) or "none"),
        ("Canonical name", dns.get("canonical_name") or "n/a"), ("Reverse DNS (PTR)", dns.get("reverse_dns") or "not available"),
        ("Address classes", ", ".join(f"{i['ip']} ({i['class']})" for i in dns.get("ip_info", [])) or "n/a"),
        ("Geolocation / ASN", "Not collected (no offline GeoIP database or external API configured)"), ("Notes", dns.get("error") or dns.get("note") or "-")], S)]
    ssl_r = d.get("ssl", {})
    el += [Paragraph("C3. SSL/TLS certificate", S["h2"]), _kv([
        ("Status", ssl_r.get("status")), ("Subject CN", ssl_r.get("subject_cn") or "n/a"), ("Issuer", ssl_r.get("issuer_org") or ssl_r.get("issuer_cn") or "n/a"),
        ("Valid from", fmt_dt(ssl_r.get("not_before")) if ssl_r.get("not_before") else "n/a"), ("Valid until", fmt_dt(ssl_r.get("not_after")) if ssl_r.get("not_after") else "n/a"),
        ("Days remaining", ssl_r.get("days_remaining", "n/a")), ("TLS version / cipher", f"{ssl_r.get('tls_version') or 'n/a'} / {ssl_r.get('cipher') or 'n/a'}"),
        ("Alt. names (SAN)", ", ".join(ssl_r.get("san", [])[:8]) or "n/a"), ("Details", ssl_r.get("error") or ssl_r.get("note") or "Certificate verified against system trust store.")], S)]
    reg = d.get("registration", {})
    el += [Paragraph("C4. WHOIS / RDAP &amp; domain age", S["h2"]), _kv([
        ("Status", reg.get("status")), ("Source", reg.get("source") or "n/a"), ("Registered", fmt_dt(reg.get("created")) if reg.get("created") else "not available"),
        ("Domain age", f"{reg['age_days']} days" if reg.get("age_days") is not None else "not available"), ("Registrar", reg.get("registrar") or "not available"),
        ("Expires", reg.get("expires") or "not available"), ("Nameservers", ", ".join(reg.get("nameservers") or []) or "not available"), ("Details", reg.get("error") or reg.get("note") or "-")], S)]
    http = d.get("http", {})
    el += [Paragraph("C5. Redirect chain", S["h2"])]
    hops = http.get("hops") or []
    if hops:
        el.append(_grid(["#", "URL", "HTTP", "Location header"], [[h["n"], _txt(h["url"], 110), h.get("status_code") or "-", _txt(h.get("location") or h.get("note") or "-", 80)] for h in hops], [8 * mm, W * 0.45, 14 * mm, W - 22 * mm - W * 0.45], S))
    else:
        el.append(Paragraph(f"No HTTP exchange recorded. Reason: {_txt(http.get('error') or http.get('status'))}", S["p"]))
    c = http.get("content")
    el += [Paragraph("C6. Page content (static analysis - no scripts executed)", S["h2"])]
    if c:
        el.append(_kv([("Page title", c.get("title") or "none"), ("Forms / password fields", f"{c['form_count']} / {'yes' if c['has_password_field'] else 'no'}"),
                       ("Form posts to other domain", "yes" if c["external_form_action"] else "no"), ("Hidden iframes", c["hidden_iframes"]),
                       ("External link ratio", c["external_link_ratio"]), ("Obfuscation markers", c["obfuscation_markers"])], S))
    else:
        el.append(Paragraph("Page content was not analysed (site unreachable, blocked, or non-HTML).", S["p"]))
    el += [Paragraph("C7. Suspicious keywords &amp; URL patterns", S["h2"])]
    pat = [i for i in scan["indicators"] if i["category"] == "URL Structure" or i["category"] == "Domain"]
    el += _bullets([f"{i['title']}: {i['detail']}" for i in pat] or ["No suspicious URL patterns found."], S)
    el += [Paragraph("C8. Machine-learning analysis", S["h2"])]
    if ml.get("status") == "ok":
        el.append(_kv([("Phishing probability", f"{ml['probability']:.1%}"), ("Decision threshold", f"{ml['threshold']:.0%} (tuned for high phishing recall)"),
                       ("Model verdict", "phishing-like" if ml["flagged"] else "not flagged"), ("Training data", ml.get("training_source") or "n/a")], S))
        el.append(_grid(["Influential feature", "Value for this URL", "Global importance"], [[x["feature"], x["value"], x["importance"]] for x in ml["top_features"][:6]], [W * 0.5, W * 0.25, W * 0.25], S))
        if ml.get("synthetic_training_data"):
            el.append(Paragraph("Caution: the bundled model was trained on a synthetic bootstrap corpus. Treat the ML score as one weak signal and retrain on real data for production use.", S["small"]))
    else:
        el.append(Paragraph(f"ML model unavailable: {_txt(ml.get('error'))}", S["p"]))
    el += [Paragraph("C9. Threat-intelligence findings", S["h2"])]
    prov = d.get("intel", {}).get("providers", [])
    el.append(_grid(["Provider", "Result", "Detail"], [[x["name"], x["status"].replace("_", " "), x["detail"]] for x in prov], [W * 0.28, W * 0.2, W * 0.52], S) if prov else Paragraph("No providers queried.", S["p"]))
    el += [Spacer(1, 4), _category_chart(scan["indicators"])]

    # D
    el += [PageBreak(), Paragraph("D. Threat Detection", S["h1"]), Paragraph("D1. Detected threat indicators", S["h2"])]
    inds = [i for i in scan["indicators"]]
    if inds:
        rows = [[Paragraph(f'<font color="{SEV_COL[i["severity"]]}"><b>{i["severity"].upper()}</b></font>', S["cell"]), i["title"] + ": " + i["detail"], i["category"],
                 {"verified": "Verified", "pattern": "Pattern", "model": "ML model"}[i["evidence"]], i["points"]] for i in inds]
        el.append(_grid(["Severity", "Indicator", "Category", "Evidence", "Pts"], rows, [18 * mm, W - 18 * mm - 28 * mm - 22 * mm - 10 * mm, 28 * mm, 22 * mm, 10 * mm], S))
        el.append(Paragraph("Evidence key: <b>Verified</b> = measured in this scan; <b>Pattern</b> = heuristic rule on URL text; <b>ML model</b> = statistical inference.", S["small"]))
    else:
        el.append(Paragraph("No threat indicators were detected.", S["p"]))
    el += [Paragraph("D2. Potential phishing techniques", S["h2"])] + _bullets(scan.get("techniques") or ["None identified from the collected evidence."], S)
    el += [Paragraph("D3. Verified positive signals", S["h2"])] + _bullets([x["text"] for x in scan.get("positives", [])] or ["None verified."], S)
    el += [Paragraph("D4. Information that could not be verified", S["h2"])] + _bullets([f"{u['label']}: {u['reason']}" for u in scan.get("unavailable", [])] or ["All applicable checks completed."], S)
    el += [Paragraph("D5. Risk severity", S["h2"]), Paragraph(f"Overall risk <b>{scan['risk_score']}/100</b> -> <b>{scan['status']}</b>. Thresholds: DANGER &ge; 65, SUSPICIOUS &ge; 35. A SAFE verdict additionally requires verified positive evidence; failed or unavailable checks yield UNKNOWN, never SAFE.", S["p"])]

    # E
    rec = scan.get("recommendations", {})
    el += [Paragraph("E. Security Recommendations", S["h1"])]
    if scan["status"] in ("DANGER", "SUSPICIOUS"):
        el += [Paragraph("Why this website is " + ("dangerous" if scan["status"] == "DANGER" else "suspicious"), S["h2"])] + _bullets(rec.get("why", []), S)
    el += [Paragraph("What users should avoid", S["h2"])] + _bullets(rec.get("avoid", []) or ["Nothing specific beyond normal caution."], S)
    el += [Paragraph("Recommended security actions", S["h2"])] + _bullets(rec.get("actions", []), S)
    el += [Paragraph("Scope note: this report analyses the URL and its server responses only. It does not establish who sent the link, when it was received, or by what channel.", S["small"])]

    # F
    el += [PageBreak(), Paragraph("F. Scan Timeline", S["h1"])]
    el.append(_grid(["Event", "Timestamp"], [[t["event"], fmt_dt(t["at"], ms=True)] for t in scan.get("timeline", [])], [W * 0.62, W * 0.38], S))
    el += [Paragraph("Individual check results", S["h2"]), _grid(["Check", "Status", "Started", "Completed", "Duration"],
           [[k["label"], k["status"], fmt_dt(k["started_at"], with_tz=False, ms=True)[11:], fmt_dt(k["completed_at"], with_tz=False, ms=True)[11:], fmt_duration(k["duration_ms"])] for k in scan["checks"]],
           [W * 0.34, W * 0.16, W * 0.17, W * 0.17, W * 0.16], S)]

    # G
    final = Table([[[big(f"FINAL VERDICT: {meta['label']}"), lab(f"Overall risk {scan['risk_score']}/100  |  Confidence {scan['confidence']}%")]]],
                  colWidths=[W], rowHeights=[20 * mm])
    final.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(meta["hex"])), ("LEFTPADDING", (0, 0), (-1, -1), 10), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    el += [KeepTogether([Paragraph("G. Final Verdict", S["h1"]), final, Spacer(1, 4), Paragraph(_txt(scan["summary"]), S["p"]),
                         Spacer(1, 6), Paragraph("Method: URL lexical features + ML classifier, DNS, TLS verification, RDAP/WHOIS domain age, SSRF-safe redirect and static page analysis, and optional threat-intelligence APIs. Automated analysis can produce false positives and false negatives; verify critical decisions independently.", S["small"])])]
    doc.build(el, canvasmaker=_Numbered)
    return buf.getvalue()
