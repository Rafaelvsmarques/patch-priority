# Local test run / Execução local

Python 3.12.16

Command: `python3 -m unittest discover -s tests -v`

Exit code: 0

```text
test_actual_cve_id_rejected (test_patch_priority.TriageTests.test_actual_cve_id_rejected) ... ok
test_bad_component_flags_and_names (test_patch_priority.TriageTests.test_bad_component_flags_and_names) ... ok
test_bad_severity_rejected (test_patch_priority.TriageTests.test_bad_severity_rejected) ... ok
test_cli_success_and_existing_output_failure (test_patch_priority.TriageTests.test_cli_success_and_existing_output_failure) ... ok
test_demo_matches_and_priority_order (test_patch_priority.TriageTests.test_demo_matches_and_priority_order) ... ok
test_duplicate_components_and_advisory_ids (test_patch_priority.TriageTests.test_duplicate_components_and_advisory_ids) ... ok
test_duplicate_json_field_and_limit (test_patch_priority.TriageTests.test_duplicate_json_field_and_limit) ... ok
test_ecosystem_isolation (test_patch_priority.TriageTests.test_ecosystem_isolation) ... ok
test_export_no_overwrite_marker (test_patch_priority.TriageTests.test_export_no_overwrite_marker) ... ok
test_inclusive_introduced_and_exclusive_fixed (test_patch_priority.TriageTests.test_inclusive_introduced_and_exclusive_fixed) ... ok
test_input_order_independent (test_patch_priority.TriageTests.test_input_order_independent) ... ok
test_invalid_range (test_patch_priority.TriageTests.test_invalid_range) ... ok
test_no_fixed_version_recommendation (test_patch_priority.TriageTests.test_no_fixed_version_recommendation) ... ok
test_no_mock_match_not_safe_claim (test_patch_priority.TriageTests.test_no_mock_match_not_safe_claim) ... ok
test_numeric_version_comparison (test_patch_priority.TriageTests.test_numeric_version_comparison) ... ok
test_synthetic_marker_required (test_patch_priority.TriageTests.test_synthetic_marker_required) ... ok

----------------------------------------------------------------------
Ran 16 tests in 0.109s

OK
```

Hosted CI was not executed locally.
