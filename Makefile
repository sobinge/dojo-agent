PYTHON ?= python3

.PHONY: test doctor demo rag

test:
	PYTHONPATH=src $(PYTHON) -m unittest discover -s tests -v

doctor:
	PYTHONPATH=src $(PYTHON) -m dojo_agent doctor

demo:
	bash examples/demo.sh

rag:
	PYTHONPATH=src $(PYTHON) -m dojo_agent rag --stats
