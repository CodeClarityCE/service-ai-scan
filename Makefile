KIND = service
NAME = ai-scan
include ../../.cloud/makefiles/component.mk

# Rewrites the committed fake-endpoint fixture records after an intended pipeline or prompt change.
fixtures:
	GOWORK=off go run . regenerate-fixtures
.PHONY: fixtures
