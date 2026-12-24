"""Severity colours and the dark-theme palette."""
import colorsys


SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


SEV_BG = {"HIGH": "#fde2e2", "MEDIUM": "#ffedd5", "LOW": "#e0f2fe"}


SEV_FG = {"HIGH": "#b91c1c", "MEDIUM": "#c2410c", "LOW": "#0369a1"}


SEV_BG2 = {"HIGH": "#fecaca", "MEDIUM": "#fed7aa", "LOW": "#bae6fd"}   # code-view line highlight


SEV_SOLID = {"HIGH": "#dc2626", "MEDIUM": "#ea580c", "LOW": "#0284c7"}  # gutter markers


TYPE_COLORS = {"BUSINESS_SERVICE": "#dbeafe", "BUSINESS_COMPONENT": "#dcfce7", "BUSINESS_OBJECT": "#fef9c3",
               "APPLET": "#fae8ff", "WORKFLOW_PROCESS": "#ffe4e6", "VIEW": "#e0e7ff"}


# Dark palette. Every other colour in the app is derived from its light value by dark_color().
DARK = dict(bg="#1f2023", bg2="#2a2c30", field="#1c1c1c", fg="#e5e7eb", muted="#9ca3af", border="#3b3f45",
            btn="#34373d", btn_hover="#40444b", btn_active="#4b5058", sel="#2f5fb3", sel_off="#34476b",
            selfg="#ffffff", trough="#17181a", accent="#60a5fa")


def dark_color(rgb, kind):
    """Re-tone a light-theme colour for a dark background. kind: 'bg' (fills) or 'fg' (text/lines)."""
    h, l, s = colorsys.rgb_to_hls(*(v / 255.0 for v in rgb))
    grey = s < 0.15
    if kind == "bg":
        l2 = 0.11 + (1 - l) * 0.6 if grey else 0.13 + (1 - l) * 0.5
        s = s if grey else s * 0.6
    else:
        l2 = min(max(1 - l, 0.68 if grey else 0.66), 0.92)
    r, g, b = colorsys.hls_to_rgb(h, l2, s)
    return "#%02x%02x%02x" % (round(r * 255), round(g * 255), round(b * 255))
