.PHONY: install dev test test-py test-js lint docker

install:
	pip install -r requirements-dev.txt

dev:
	uvicorn app.main:app --reload --port 8000

test: test-py test-js

test-py:
	pytest -q

test-js:
	node --test tests/js/*.test.mjs

lint:
	ruff check . && ruff format --check .

docker:
	docker compose up --build
