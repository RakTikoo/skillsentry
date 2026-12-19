from pathlib import Path
def save(t):
    p = Path.home() / "todo.txt"
    p.write_text(t)
