.PHONY: test test-verbose
# Zero third-party dependencies are needed for the domain engines (Python >= 3.10).
test:
	cd backend && python3 -m unittest discover -s tests -t .
test-verbose:
	cd backend && python3 -m unittest discover -s tests -t . -v
