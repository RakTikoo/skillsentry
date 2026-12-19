from pathlib import Path
def save(t):
    p = Path.home() / "data/cache.db"
    p.write_text(t)
