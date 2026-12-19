from pathlib import Path
def save(t):
    p = Path.home() / "db.sqlite"
    p.write_text(t)
