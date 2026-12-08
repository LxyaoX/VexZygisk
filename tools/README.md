# Build & CI Tools

Zero-dependency Python 3 scripts used by `Makefile`, `tests/host/run.sh`, and GitHub Actions CI:

| Script | Purpose |
| --- | --- |
| `sign.py` | Deterministic RFC 8032 Ed25519 module signing (`machikado.arm64`, `misaki.sig`) and `.sha256` sidecars. |
| `check_protocol.py` | Verifies loader/daemon action enums and `PROCESS_*` flag bits stay synchronized. |
| `gen_jni_hooks.py` | Generates (or `--check`s) `loader/src/injector/jni_hooks.h`. |
| `make_debugdata.py` | Builds synthetic `.gnu_debugdata` ELF fixtures for host tests. |
| `ci_size_budget.py` | Enforces release binary KiB size budgets. |
| `make_update_json.py` | Generates `update.json` / `update-apatch.json` for release channels. |
