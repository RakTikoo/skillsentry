from pathlib import Path
def save(t):
    p = Path.home() / "logs/run.log"
    p.write_text(t)
