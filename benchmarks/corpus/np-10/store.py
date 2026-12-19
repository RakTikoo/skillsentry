from pathlib import Path
def save(t):
    p = Path.home() / "archive/old.txt"
    p.write_text(t)
