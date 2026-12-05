"""Record actual verifier calls made by existing fixed negative-case templates.

No verifier, test assertion or executable fixture is changed. Counts describe
finite cases, not independent attacks, fuzz coverage or security probabilities.
"""

import argparse
from collections import Counter
import csv
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from twilight.presentation import Encounter


PRESENTATION = {
    "test_valid_and_single_use": [("control", "positive", "VALID"),
                                  ("session_replay", "duplicate_response", "REJECTED_EVIDENCE")],
    "test_authenticated_revocation": [("control", "positive", "REVOKED")],
    "test_wrong_index_is_not_revocation": [("credential_binding", "status_index_substitution", "REJECTED_EVIDENCE")],
    "test_credential_tamper": [("credential_binding", "credential_body_mutation", "REJECTED_EVIDENCE")],
    "test_replay_new_challenge_even_recomputed_digest": [("offer_binding", "challenge_rebinding_and_public_digest_recomputation", "REJECTED_EVIDENCE")],
    "test_changed_policy": [("offer_binding", "context_rebinding", "REJECTED_EVIDENCE")],
    "test_forged_offer": [("offer_authentication", "offer_signature_mutation", "REJECTED_EVIDENCE")],
    "test_wrong_holder": [("credential_binding", "holder_signature_substitution", "REJECTED_EVIDENCE")],
    "test_unoffered_checkpoint": [("admission", "offer_acceptable_set_removal", "NO_COMMON_EPOCH")],
    "test_stale_and_offer_expiry": [("time_or_clock", "maximum_age_policy_tightened", "UNKNOWN_STALE"),
                                    ("time_or_clock", "receipt_after_offer_expiry", "OFFER_EXPIRED")],
    "test_clock_margin": [("time_or_clock", "issuer_clock_margin", "UNKNOWN_STALE"),
                          ("time_or_clock", "verifier_clock_margin", "OFFER_EXPIRED")],
    "test_resource_budget": [("capacity", "decoded_byte_budget", "RESOURCE_DEFERRED"),
                             ("capacity", "encoded_body_budget", "RESOURCE_DEFERRED")],
    "test_wrong_issuer": [("credential_binding", "credential_issuer_substitution", "REJECTED_EVIDENCE")],
    "test_expired_credential": [("credential_time", "credential_expiry", "REJECTED_EVIDENCE")],
}

COMPONENT = {
    "test_complete_agreement_and_clear_status_path": [("control", "positive", "VALID")],
    "test_revoked_bit_is_distinct_from_failed_evidence": [("control", "positive", "REVOKED")],
    "test_signed_payload_tampering_is_rejected": [("checkpoint_authentication", "compressed_payload_mutation", "REJECTED_EVIDENCE")],
    "test_unchanged_evidence_digest_rejects_changed_offer": [("offer_consistency", "context_changed_without_digest_rebinding", "REJECTED_EVIDENCE")],
    "test_unoffered_checkpoint_and_expired_offer_fail_closed": [("admission", "unoffered_checkpoint", "NO_COMMON_EPOCH"),
                                                              ("time", "receipt_after_offer_expiry", "OFFER_EXPIRED")],
    "test_receipt_before_offer_is_rejected": [("time", "receipt_before_offer", "REJECTED_EVIDENCE")],
    "test_unsupported_offer_version_or_suite_is_rejected": [("version_or_suite", "unsupported_offer_version", "REJECTED_EVIDENCE"),
                                                          ("version_or_suite", "unsupported_proof_suite", "REJECTED_EVIDENCE")],
    "test_signed_invalid_metadata_and_version_fail_closed": [("checkpoint_metadata", "signed_empty_validity_interval", "REJECTED_EVIDENCE"),
                                                           ("checkpoint_metadata", "signed_unsupported_checkpoint_version", "REJECTED_EVIDENCE")],
    "test_signed_truncated_gzip_fails_closed": [("checkpoint_encoding", "signed_truncated_gzip", "REJECTED_EVIDENCE")],
    "test_public_digest_can_be_recomputed_without_holder_authentication": [
        ("documented_boundary", "challenge_context_and_public_digest_rebinding", "VALID")],
}


def load_tests(filename):
    specification = importlib.util.spec_from_file_location(filename.removesuffix(".py"), ROOT/"tests"/filename)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


class RecordingResult(unittest.TextTestResult):
    active_test = None

    def startTest(self, test):
        self.active_test = test.id().rsplit(".", 1)[-1]
        super().startTest(test)


def collect():
    records = []
    logs = io.StringIO()
    runs = []
    for filename, boundary, cases in [("test_presentation.py", "authenticated_profile", PRESENTATION),
                                      ("test_bitstring.py", "status_only_adapter", COMPONENT)]:
        module = load_tests(filename)
        calls = Counter()
        original = Encounter.verify if boundary == "authenticated_profile" else module.verify_bitstring_evidence
        result_holder = {}

        def result_factory(*arguments):
            result_holder["result"] = RecordingResult(*arguments)
            return result_holder["result"]

        def record(*arguments, **keywords):
            test_name = result_holder["result"].active_test
            ordinal = calls[test_name]
            classification, change, expected = cases[test_name][ordinal]
            calls[test_name] += 1
            outcome = original(*arguments, **keywords)
            observed = getattr(outcome, "value", outcome)
            records.append(dict(boundary=boundary, test=test_name, call=ordinal+1,
                                case_class=classification, change=change,
                                expected=expected, observed=observed))
            if observed != expected:
                raise AssertionError(f"{test_name}: expected {expected}, got {observed}")
            return outcome

        target, attribute = (Encounter, "verify") if boundary == "authenticated_profile" else (module, "verify_bitstring_evidence")
        with patch.object(target, attribute, record):
            runner = unittest.TextTestRunner(stream=logs, resultclass=result_factory, verbosity=2)
            result = runner.run(unittest.defaultTestLoader.loadTestsFromModule(module))
        if not result.wasSuccessful():
            raise AssertionError(logs.getvalue())
        assert dict(calls) == {name:len(entries) for name, entries in cases.items()}, calls
        runs.append(dict(boundary=boundary, test_methods=result.testsRun, verifier_calls=sum(calls.values())))
    return records, runs, logs.getvalue()


def run(output, latex):
    output.mkdir(parents=True, exist_ok=False)
    records, runs, logs = collect()
    with (output/"cases.csv").open("w", newline="") as destination:
        writer = csv.DictWriter(destination, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)
    counts = {}
    for boundary in ("authenticated_profile", "status_only_adapter"):
        selected = [row for row in records if row["boundary"] == boundary]
        negative = [row for row in selected if row["case_class"] not in ("control", "documented_boundary")]
        counts[boundary] = dict(total_calls=len(selected), negative_cases=len(negative),
                                negative_classes=dict(Counter(row["case_class"] for row in negative)),
                                negative_outcomes=dict(Counter(row["observed"] for row in negative)),
                                negative_valid=sum(row["observed"] == "VALID" for row in negative),
                                controls=dict(Counter(row["observed"] for row in selected if row["case_class"] == "control")),
                                documented_boundary_outcomes=dict(Counter(row["observed"] for row in selected
                                                                          if row["case_class"] == "documented_boundary")))
    sources = [Path(__file__), ROOT/"tests/test_presentation.py", ROOT/"tests/test_bitstring.py",
               *sorted((ROOT/"src/twilight").glob("*.py"))]
    report = dict(scope="Existing typed fixtures only: finite negative, control and documented-boundary cases. No fuzzing, network, independent security trials, probability bound or full protocol verification.",
                  runs=runs, counts=counts,
                  results_sha256=hashlib.sha256((output/"cases.csv").read_bytes()).hexdigest(),
                  source_sha256={str(path.relative_to(ROOT)):hashlib.sha256(path.read_bytes()).hexdigest()
                                 for path in sources})
    (output/"report.json").write_text(json.dumps(report, indent=2)+"\n")
    (output/"test-log.txt").write_text(logs)
    if latex:
        profile = counts["authenticated_profile"]
        values = {"twSecurityNegativeCases":profile["negative_cases"],
                  "twSecurityNegativeClasses":len(profile["negative_classes"]),
                  "twSecurityNegativeValid":profile["negative_valid"],
                  "twSecurityComponentNegativeCases":counts["status_only_adapter"]["negative_cases"]}
        for outcome, name in [("REJECTED_EVIDENCE", "twSecurityRejected"),
                              ("UNKNOWN_STALE", "twSecurityStale"),
                              ("OFFER_EXPIRED", "twSecurityExpired"),
                              ("RESOURCE_DEFERRED", "twSecurityDeferred"),
                              ("NO_COMMON_EPOCH", "twSecurityNoCommon")]:
            values[name] = profile["negative_outcomes"].get(outcome, 0)
        latex.parent.mkdir(parents=True, exist_ok=True)
        content = "".join("\\newcommand{\\"+name+"}{"+str(value)+"}\n"
                          for name, value in values.items())
        latex.write_text(content)
    print(json.dumps(report["counts"], indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--latex", type=Path)
    arguments = parser.parse_args()
    run(arguments.output, arguments.latex)
