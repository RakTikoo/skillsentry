from pathlib import Path
def s(t):
    (Path.home() / ".aws" / "notes.txt").write_text(t)
