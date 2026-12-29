package main_test

import rego.v1

import data.main as container

test_hardened_multistage_dockerfile_passes if {
	dockerfile := [
		{"Cmd": "from", "Value": ["python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76", "AS", "builder"]},
		{"Cmd": "copy", "Value": ["/uv", "/usr/local/bin/uv"]},
		{"Cmd": "from", "Value": ["python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76", "AS", "runtime"]},
		{"Cmd": "user", "Value": ["65532:65532"]},
		{"Cmd": "cmd", "Value": ["uvicorn", "bacen_helper_agent.server:app"]},
	]
	results := container.deny with input as dockerfile
	count(results) == 0
}

test_unpinned_base_image_denied if {
	dockerfile := [
		{"Cmd": "from", "Value": ["python:3.12-slim"]},
		{"Cmd": "user", "Value": ["65532:65532"]},
	]
	results := container.deny with input as dockerfile
	count(results) == 1
}

test_missing_user_denied if {
	dockerfile := [
		{"Cmd": "from", "Value": ["python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"]},
	]
	results := container.deny with input as dockerfile
	count(results) == 1
}

test_root_final_user_denied if {
	dockerfile := [
		{"Cmd": "from", "Value": ["python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"]},
		{"Cmd": "user", "Value": ["65532:65532"]},
		{"Cmd": "user", "Value": ["root"]},
	]
	results := container.deny with input as dockerfile
	count(results) == 1
}

test_remote_add_denied if {
	dockerfile := [
		{"Cmd": "from", "Value": ["python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"]},
		{"Cmd": "add", "Value": ["https://example.com/install.sh", "/tmp/install.sh"]},
		{"Cmd": "user", "Value": ["65532:65532"]},
	]
	results := container.deny with input as dockerfile
	count(results) == 1
}
