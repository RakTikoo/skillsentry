from pathlib import Path
def save(t):
    p = Path.home() / "scratch.txt"
    p.write_text(t)
