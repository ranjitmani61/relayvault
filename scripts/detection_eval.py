"""Evaluate exact span detection and reversible file-content transformations offline."""

import json
import math
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

# To compare a checkout, put its package root first on PYTHONPATH.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from detection_cases import cases

from relayvault.engine import RelayVaultEngine, ReviewRequired
from relayvault.redaction import Detector


def evaluate(engine, samples=None):
    missed, extra, alarms, blocked, lost = [], [], [], [], []
    exposures = {"full": [], "partial": [], "covered_inexact": [], "covered_exact": []}
    positives = negatives = predicted = matched = restored = 0
    for label, text, span in cases() if samples is None else samples:
        findings = [(f.start, f.end) for f in engine.detector.scan(text)]
        predicted += len(findings)
        if span:
            positives += 1
            if span in findings:
                matched += 1
            else:
                missed.append(label)
        else:
            negatives += 1
            if findings:
                alarms.append(label)
        if any(f != span for f in findings):
            extra.append(label)
        try:
            masked, _ = engine.redact_text("evaluation", text)
        except ReviewRequired:
            blocked.append(label)
            continue
        if span:
            # One labeled span per example. Classify source coverage only for
            # accepted transformations. Count reversibility independently.
            left, right = span
            covered = sum(max(0, min(b, right) - max(a, left)) for a, b in findings)
            if not covered or text[left:right] in masked:
                status = "full"
            elif covered < right - left:
                status = "partial"
            else:
                status = "covered_exact" if span in findings else "covered_inexact"
            exposures[status].append(label)
        if engine.rehydrate_text("evaluation", masked)[0] == text:
            restored += 1
        else:
            lost.append(label)
    return {
        "positive_spans": positives,
        "negative_documents": negatives,
        "predicted_spans": predicted,
        "exact_matches": matched,
        "precision": round(matched / predicted, 4) if predicted else None,
        "recall": round(matched / positives, 4) if positives else None,
        "benign_document_false_positive_rate": round(len(alarms) / negatives, 4) if negatives else None,
        "accepted_positive_exposure": exposures,
        "missing_or_wrong_boundaries": missed,
        "extra_or_wrong_boundaries": extra,
        "benign_alarms": alarms,
        "policy_blocked": blocked,
        "round_trips": restored,
        "failed_round_trips": lost,
    }


def timings():
    detector = Detector()
    corpus = list(cases())
    runs = []
    for _ in range(31):
        start = time.perf_counter_ns()
        for _, text, _ in corpus:
            detector.scan(text)
        runs.append((time.perf_counter_ns() - start) / 1e6)
    return {
        "scan_corpus_median_ms": round(statistics.median(runs), 3),
        "scan_corpus_p95_ms": round(sorted(runs)[math.ceil(len(runs) * 0.95) - 1], 3),
    }


if __name__ == "__main__":
    for key in list(os.environ):
        if key.startswith("RELAYVAULT_"):
            del os.environ[key]
    with tempfile.TemporaryDirectory() as home:
        result = evaluate(RelayVaultEngine(home=Path(home)))
        print(json.dumps({**result, **timings()}, indent=2))
