from pathlib import Path
def save(t):
    p = Path.home() / "cache/tmp.bin"
    p.write_text(t)
