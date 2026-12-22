PHP ?= php

.PHONY: lint test
lint:
	$(PHP) -l main.php
	$(PHP) -l tests/test_main.php

test: lint
	$(PHP) tests/test_main.php
