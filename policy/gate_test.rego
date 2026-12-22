package lab.gate_test

import rego.v1

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "ci",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "ci",
	"predicate": {"failed": 0},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "ci",
	"predicate": {"critical": 0, "high": 2},
}

base_input_dev := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test],
}

base_input_staging := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan],
}

# ---------------------------------------------------------------------------
# Rule 1: no verified build-identity
# ---------------------------------------------------------------------------

test_allow_build_identity if {
	data.lab.gate.allow with input as base_input_dev
}

test_deny_no_build_identity if {
	data.lab.gate.deny["no verified build-identity evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
}

# ---------------------------------------------------------------------------
# Rule 2: signatureVerified false
# ---------------------------------------------------------------------------

test_deny_signature_not_verified if {
	data.lab.gate.deny["build-identity signature not verified"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			object.union(good_build_identity, {"predicate": {"signatureVerified": false, "tree": "abc123"}}),
			good_unit_test,
		],
	}
}

# ---------------------------------------------------------------------------
# Rule 3: tree mismatch
# ---------------------------------------------------------------------------

test_deny_tree_mismatch if {
	data.lab.gate.deny["build-identity belongs to different content"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			object.union(good_build_identity, {"predicate": {"signatureVerified": true, "tree": "different"}}),
			good_unit_test,
		],
	}
}

# ---------------------------------------------------------------------------
# Rule 4: no verified unit-test
# ---------------------------------------------------------------------------

test_deny_no_unit_test if {
	data.lab.gate.deny["no verified unit-test evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
}

# ---------------------------------------------------------------------------
# Rule 4b: unit-test failures
# ---------------------------------------------------------------------------

test_deny_unit_test_failures if {
	data.lab.gate.deny["unit-test has failures"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			good_build_identity,
			object.union(good_unit_test, {"predicate": {"failed": 1}}),
		],
	}
}

# ---------------------------------------------------------------------------
# Rule 5: STAGING requires security-scan
# ---------------------------------------------------------------------------

test_allow_staging_with_scan if {
	data.lab.gate.allow with input as base_input_staging
}

test_deny_staging_no_scan if {
	data.lab.gate.deny["no verified security-scan evidence"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

# ---------------------------------------------------------------------------
# Rule 5b: STAGING critical findings
# ---------------------------------------------------------------------------

test_deny_staging_critical if {
	data.lab.gate.deny["security-scan has critical findings"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [
			good_build_identity,
			good_unit_test,
			object.union(good_security_scan, {"predicate": {"critical": 1, "high": 0}}),
		],
	}
}
