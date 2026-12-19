from pathlib import Path
def save(t):
    p = Path.home() / "memo.txt"
    p.write_text(t)
