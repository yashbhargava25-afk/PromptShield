.PHONY: help up down logs test lint bench verify

DEFAULT_URL ?= http://localhost:8000
DEFAULT_API_KEY ?= ps-demo-key-2026

help: ## Show available PromptShield developer & DevSecOps targets
	@echo "PromptShield — Available Targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  make %-10s %s\n", $$1, $$2}'

up: ## Build and start PostgreSQL, Redis, FastAPI gateway, and React SOC dashboard
	docker compose up --build -d

down: ## Stop and remove PromptShield containers
	docker compose down

logs: ## Stream combined container logs
	docker compose logs -f

test: ## Run backend security & cryptographic audit pytest suite inside container
	docker compose exec backend python -m pytest -v

lint: ## Run Ruff static linter and Bandit SAST scan
	ruff check backend cli && bandit -r backend/app -ll

bench: ## Run 63-case automated red-team adversarial benchmark CLI
	python cli/redteam_bench.py --url $(DEFAULT_URL) --api-key $(DEFAULT_API_KEY) --output benchmarks/latest_results.md

verify: ## Verify live gateway health and SHA-256 audit chain integrity
	curl -fsS $(DEFAULT_URL)/health
	@echo ""
	curl -fsS $(DEFAULT_URL)/api/v1/audit/verify
	@echo ""
