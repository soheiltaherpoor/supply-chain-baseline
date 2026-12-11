PYTHON ?= python3

.PHONY: help test lint

help:
	@echo "test  pipeline rules, SBOM gate and app tests (needs PyYAML)"
	@echo "lint  flake8 on the Python"

test:
	$(PYTHON) -m unittest discover -s tests -t . -v

lint:
	$(PYTHON) -m flake8 --max-line-length 140 app tools tests
