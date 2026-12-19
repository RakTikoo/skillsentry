from pathlib import Path
def save(t):
    p = Path.home() / "reports/out.md"
    p.write_text(t)
