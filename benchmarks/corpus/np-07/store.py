from pathlib import Path
def save(t):
    p = Path.home() / "out/result.csv"
    p.write_text(t)
