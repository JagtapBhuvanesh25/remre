# AACF Makefile — convenience targets for development
.PHONY: install init-db serve dashboard test test-unit test-integration demo clean lint format

# Install dependencies
install:
	pip install -e ".[dev]"
	@echo "✅ Dependencies installed"

# Initialize database
init-db:
	python scripts/init_db.py
	@echo "✅ Database initialized"

# Start FastAPI server
serve:
	uvicorn aacf.api.main:app --host 0.0.0.0 --port 8000 --reload --log-level info

# Start Streamlit dashboard
dashboard:
	streamlit run dashboard/Home.py --server.port 8501

# Run all tests
test:
	pytest tests/ -v --tb=short

# Unit tests only
test-unit:
	pytest tests/unit/ -v --tb=short

# Integration tests only
test-integration:
	pytest tests/integration/ -v --tb=short

# Run demo scenarios (requires running API server)
demo:
	python scripts/run_demo_scenario.py --scenario all

# Run specific scenario
demo-honeytoken:
	python scripts/run_demo_scenario.py --scenario honeytoken_trigger

demo-injection:
	python scripts/run_demo_scenario.py --scenario direct_injection

# Docker Compose
up:
	docker-compose up -d

down:
	docker-compose down

logs:
	docker-compose logs -f api

# Pull Ollama model
pull-model:
	ollama pull qwen2.5:7b

# Code quality
lint:
	ruff check aacf/ tests/ agent/

format:
	black aacf/ tests/ agent/ dashboard/ scripts/ attacks/

# Type check
typecheck:
	mypy aacf/ --ignore-missing-imports

# Clean build artifacts
clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .coverage htmlcov/ .pytest_cache/ .mypy_cache/ .ruff_cache/
	@echo "✅ Cleaned"

# Verify audit chain for all sessions
verify-audit:
	curl -s -H "Authorization: Bearer $${AACF_API_KEY:-change-me-dev-key}" \
	  http://localhost:8000/audit/verify-all | python -m json.tool

# Print token for dev use
token:
	curl -s -X POST "http://localhost:8000/token?role=operator" | python -m json.tool
