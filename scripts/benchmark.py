"""Run against the installed package, or set PYTHONPATH to an archived checkout."""

import inspect
import json
import math
import os
import platform
import resource
import sqlite3
import statistics
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from relayvault import __version__
from relayvault.engine import RelayVaultEngine, canonical
from relayvault.maintenance import backup_vault, restore_vault


def timed(fn):
    start = time.perf_counter_ns()
    fn()
    return round((time.perf_counter_ns() - start) / 1e6, 3)


def benchmark(base: Path):
    engine = RelayVaultEngine(home=base / "home")
    samples = {}

    def measure(name, fn, n=20):
        samples[name] = [timed(fn) for _ in range(n)]

    def commit():
        engine.commit_checkpoint(
            "sample",
            "producer",
            "Fix retries",
            ["Keep timeout"],
            [],
            {"src/config.py": "CONTACT='ops@example.org'"},
            ["Run tests"],
        )

    def checkout(**kwargs):
        return engine.checkout_handoff("sample", **kwargs)

    commit()
    initial_bytes = Path(engine.db_path).stat().st_size
    measure("commit", commit, 50)
    measure("checkout_51", checkout)
    with ThreadPoolExecutor(max_workers=4) as pool:
        samples["four_writers"] = list(pool.map(timed, [commit] * 40))
    for _ in range(209):
        commit()
    assert len(checkout()["branch_lineage"]) == 300
    measure("checkout_300", checkout)
    size = {"full": len(canonical(checkout()))}
    if "compact" in inspect.signature(engine.checkout_handoff).parameters:
        size["compact"] = len(canonical(checkout(compact=True)))
        measure("compact_300", lambda: checkout(compact=True))
    measure("verify_300", engine.verify_all, 10)
    db_size = Path(engine.db_path).stat().st_size
    i = iter(range(10))
    measure("backup_300", lambda: backup_vault(engine, base / str(next(i))), 10)
    j = iter(range(10))
    measure("restore_300", lambda: restore_vault(base / "0", base / ("restore" + str(next(j)))), 10)
    text = ("CONTACT='ops@example.org'\n" + "# sample code block\n" * 50) * 256
    masked, count = engine.redact_text("sample", text)
    assert count == 256 and engine.rehydrate_text("sample", masked)[0] == text
    measure("redact", lambda: engine.redact_text("sample", text), 10)
    measure("rehydrate", lambda: engine.rehydrate_text("sample", masked), 10)
    return dict(
        package=__version__,
        python=platform.python_version(),
        sqlite=sqlite3.sqlite_version,
        os=platform.platform(),
        database_bytes=[initial_bytes, db_size],
        checkout_bytes=size,
        redaction_bytes=len(text),
        rehydration_bytes=len(masked),
        latency_ms={
            k: dict(median=round(statistics.median(v), 3), p95=sorted(v)[math.ceil(len(v) * 0.95) - 1])
            for k, v in samples.items()
        },
        samples_ms=samples,
    )


if __name__ == "__main__":
    for key in list(os.environ):
        if key.startswith("RELAYVAULT_"):
            del os.environ[key]
    start = time.process_time()
    with tempfile.TemporaryDirectory() as root:
        report = benchmark(Path(root))
    report.update(
        cpu_seconds=round(time.process_time() - start, 3),
        maxrss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    )
    print(json.dumps(report, indent=2))
