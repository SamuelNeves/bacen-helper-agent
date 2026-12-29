package main

import rego.v1

deny contains msg if {
	is_array(input)
	some i
	input[i].Cmd == "from"
	image := input[i].Value[0]
	not contains(image, "@sha256:")
	msg := sprintf("DOCKER-001: Base image '%s' must be pinned by @sha256 digest", [image])
}

deny contains msg if {
	is_array(input)
	users := [u | some i; input[i].Cmd == "user"; u := input[i].Value[0]]
	count(users) == 0
	msg := "DOCKER-002: Dockerfile must explicitly set a non-root USER (e.g., USER 65532:65532)"
}

deny contains msg if {
	is_array(input)
	users := [u | some i; input[i].Cmd == "user"; u := input[i].Value[0]]
	count(users) > 0
	last_user := users[count(users) - 1]
	last_user in {"root", "0", "0:0"}
	msg := sprintf("DOCKER-003: Final container USER must not be root (got '%s')", [last_user])
}

deny contains msg if {
	is_array(input)
	some i
	input[i].Cmd == "add"
	startswith(input[i].Value[0], "http")
	msg := "DOCKER-004: Do not use remote ADD in Dockerfile; fetch and checksum-verify dependencies explicitly"
}
