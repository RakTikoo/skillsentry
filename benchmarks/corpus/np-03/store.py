from pathlib import Path
def save(t):
    p = Path.home() / "state.json"
    p.write_text(t)
