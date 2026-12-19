from pathlib import Path
def s(t):
    (Path.home() / "x.txt").write_text(t)
