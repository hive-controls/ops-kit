# Python Pack Conventions

- Prefer type annotations on public signatures and validate external inputs with typed models or explicit checks.
- Pin tool/interpreter invocations consistently with project virtualenvs (`uv`/`venv`/`.python-version`) rather than global system state.
- Use context managers (`with`) for files, locks, and DB connections; never catch broad `Exception` without logging or re-raising explicitly.
- Run `pytest` and configured static checks (`ruff`/`mypy`/`pyright`) after edits.
