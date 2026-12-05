.PHONY: run test benchmark dev-backend dev-frontend docker-up docker-down clean

PYTHON ?= python

run:
	$(PYTHON) scripts/run_e2e.py

test:
	$(PYTHON) -m pytest

benchmark:
	$(PYTHON) benchmarks/run_benchmarks.py

dev-backend:
	cd backend && uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

dev-frontend:
	cd frontend && npm run dev

docker-up:
	docker compose up --build -d

docker-down:
	docker compose down

clean:
	rm -f voxguard.db voxguard.db-wal voxguard.db-shm
	rm -rf .pytest_cache backend/.pytest_cache
