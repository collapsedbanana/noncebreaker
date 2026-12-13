"""Convertit rapport/RAPPORT.md en rapport/RAPPORT.pdf.

Chaîne pure Python : markdown -> HTML -> PDF (xhtml2pdf). On embarque la police
DejaVu (large couverture Unicode) pour les symboles mathématiques et le schéma du
réseau en caractères semi-graphiques.
"""
import os
import sys
import markdown
from xhtml2pdf import pisa

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAP = os.path.join(ROOT, "rapport")
# Polices copiées dans le projet (le bac à sable interdit de lire hors du dossier).
FONTS = os.path.join(RAP, "fonts")
# Fichier à convertir : argument optionnel (nom de base), RAPPORT par défaut.
STEM = sys.argv[1] if len(sys.argv) > 1 else "RAPPORT"
SRC = os.path.join(RAP, f"{STEM}.md")
DST = os.path.join(RAP, f"{STEM}.pdf")


def md_to_html(md_text: str) -> str:
    body = markdown.markdown(
        md_text,
        extensions=["tables", "fenced_code", "sane_lists", "toc"],
    )
    sans = os.path.join(FONTS, "DejaVuSans.ttf").replace("\\", "/")
    sans_b = os.path.join(FONTS, "DejaVuSans-Bold.ttf").replace("\\", "/")
    mono = os.path.join(FONTS, "DejaVuSansMono.ttf").replace("\\", "/")
    css = f"""
    @font-face {{ font-family: dvs; src: url('{sans}'); }}
    @font-face {{ font-family: dvs; src: url('{sans_b}'); font-weight: bold; }}
    @font-face {{ font-family: dvm; src: url('{mono}'); }}
    @page {{ size: A4; margin: 1.8cm 1.6cm; }}
    body {{ font-family: dvs; font-size: 10.5pt; line-height: 1.4; color: #1a1a1a; }}
    h1 {{ font-size: 19pt; color: #243b5a; border-bottom: 2px solid #243b5a; padding-bottom: 4px; }}
    h2 {{ font-size: 14pt; color: #243b5a; margin-top: 16px; }}
    h3 {{ font-size: 11.5pt; color: #3b6ea5; }}
    code {{ font-family: dvm; font-size: 9pt; background: #f2f2f2; }}
    pre {{ font-family: dvm; font-size: 8pt; background: #f5f5f5; border: 1px solid #ddd;
           padding: 6px; line-height: 1.15; }}
    table {{ border-collapse: collapse; width: 100%; font-size: 9pt; }}
    th, td {{ border: 1px solid #bbb; padding: 3px 6px; }}
    th {{ background: #e8eef5; }}
    blockquote {{ color: #555; border-left: 3px solid #ccc; padding-left: 10px; }}
    img {{ max-width: 100%; }}
    """
    return f"<html><head><meta charset='utf-8'><style>{css}</style></head><body>{body}</body></html>"


def link_callback(uri, rel):
    # Résout les chemins d'images relatifs (figures/...) depuis le dossier rapport.
    if uri.startswith("figures/"):
        return os.path.join(RAP, uri.replace("/", os.sep))
    return uri


def main():
    with open(SRC, encoding="utf-8") as fh:
        html = md_to_html(fh.read())
    with open(DST, "wb") as out:
        result = pisa.CreatePDF(html, dest=out, link_callback=link_callback,
                                encoding="utf-8")
    if result.err:
        raise SystemExit(f"echec conversion PDF ({result.err} erreurs)")
    print(f"PDF -> {DST} ({os.path.getsize(DST)} octets)")


if __name__ == "__main__":
    main()
