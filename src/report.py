from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib.units import cm
from reportlab.lib import colors
from pathlib import Path
from typing import Dict, Any


def _line(c, x1, y1, x2, y2):
    c.line(x1, y1, x2, y2)


def write_pdf_report(out_path: Path, j: Dict[str, Any], score: float, verdict: str):
    out_path.parent.mkdir(parents=True, exist_ok=True)
    c = canvas.Canvas(str(out_path), pagesize=A4)
    width, height = A4

    # Header
    c.setFont("Helvetica-Bold", 16)
    c.drawString(2*cm, height-2*cm, "APK Fraud Scan Report")

    c.setFont("Helvetica", 10)
    c.drawString(2*cm, height-3*cm, f"Package: {j.get('package')}")
    c.drawString(2*cm, height-3.5*cm, f"Label: {j.get('label')}")
    c.drawString(2*cm, height-4*cm, f"SHA256: {j.get('sha256')}")

    # Verdict box
    c.setStrokeColor(colors.black)
    c.rect(2*cm, height-6*cm, 12*cm, 2*cm)
    c.setFont("Helvetica-Bold", 12)
    c.drawString(2.3*cm, height-4.7*cm, f"Verdict: {verdict.upper()}  (score={score:.3f})")

    # Key indicators
    y = height-7.5*cm
    c.setFont("Helvetica-Bold", 12)
    c.drawString(2*cm, y, "Indicators")
    y -= 0.5*cm
    c.setFont("Helvetica", 10)
    indicators = [
        f"Permissions: {len(j.get('permissions') or [])}",
        f"Dangerous perms present: {sum(int('SEND_SMS' in p or 'READ_SMS' in p or 'SYSTEM_ALERT_WINDOW' in p or 'REQUEST_INSTALL_PACKAGES' in p) for p in (j.get('permissions') or []))}",
        f"Exported components: act={j.get('exported',{}).get('exported_activities',0)}, svc={j.get('exported',{}).get('exported_services',0)}, rcv={j.get('exported',{}).get('exported_receivers',0)}",
        f"Cert SHA256: {j.get('cert_sha256') or 'n/a'} (Issuer CN: {j.get('issuer_cn') or 'n/a'})",
        f"URLs found: {j.get('domain_stats',{}).get('total_urls',0)} (unique domains: {j.get('domain_stats',{}).get('unique_domain_count',0)})",
        f"Icon pHash: {j.get('icon_phash') or 'n/a'}",
    ]

    # Add VirusTotal info if present
    vt = j.get("virustotal") or {}
    if vt.get("enabled"):
        stats = vt.get("stats", {})
        indicators.append(
            f"VirusTotal: malicious={stats.get('malicious',0)}, suspicious={stats.get('suspicious',0)}, harmless={stats.get('harmless',0)}, undetected={stats.get('undetected',0)}"
        )

    for s in indicators:
        c.drawString(2*cm, y, s)
        y -= 0.5*cm

    # URLs (top 10)
    urls = j.get('urls') or []
    if urls:
        y -= 0.5*cm
        c.setFont("Helvetica-Bold", 12)
        c.drawString(2*cm, y, "Sample URLs")
        y -= 0.5*cm
        c.setFont("Helvetica", 9)
        for u in urls[:10]:
            c.drawString(2*cm, y, (u[:95] + '...') if len(u) > 95 else u)
            y -= 0.45*cm
            if y < 2*cm:
                c.showPage(); y = height-2*cm

    c.showPage()
    c.save()
