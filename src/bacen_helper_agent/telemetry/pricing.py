"""Versioned late-2026 Vertex AI Gemini 3.8 / 4 pricing & cost guards (SPEC-05 OBS-SLO-003)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from bacen_helper_agent.config import PROHIBITED_MODELS

PRICING_TABLE_VERSION = "2026-12-29"
DEFAULT_REGIONAL_MULTIPLIER = 1.10


@dataclass(frozen=True, slots=True)
class ModelPricing:
    """Per-million-token global USD pricing and cache/regional metadata for a Vertex AI model."""

    model_id: str
    input_per_1m_usd: float
    output_per_1m_usd: float
    cache_read_discount: float
    regional_surcharge_multiplier: float = DEFAULT_REGIONAL_MULTIPLIER
    supports_explicit_cache: bool = False

    @property
    def cached_input_per_1m_usd(self) -> float:
        """Effective global USD cost per 1M cached input tokens."""
        return round(self.input_per_1m_usd * (1.0 - self.cache_read_discount), 6)


# Verified late-2026 Vertex AI GA model pricing (SPEC-00 Section 2.2 / SPEC-05 OBS-SLO-003).
# Gemini 4 models use implicit-only caching (95% read discount); Gemini 3.8 supports 90% discount.
# Thinking/reasoning tokens are billed at the model's output token rate.
MODEL_PRICING_TABLE: dict[str, ModelPricing] = {
    "gemini-3.8-flash": ModelPricing(
        model_id="gemini-3.8-flash",
        input_per_1m_usd=0.30,
        output_per_1m_usd=2.50,
        cache_read_discount=0.90,
        regional_surcharge_multiplier=1.10,
        supports_explicit_cache=True,
    ),
    "gemini-4-hydrogen": ModelPricing(
        model_id="gemini-4-hydrogen",
        input_per_1m_usd=1.50,
        output_per_1m_usd=7.50,
        cache_read_discount=0.95,
        regional_surcharge_multiplier=1.10,
        supports_explicit_cache=False,
    ),
    "gemini-4-neon": ModelPricing(
        model_id="gemini-4-neon",
        input_per_1m_usd=3.00,
        output_per_1m_usd=15.00,
        cache_read_discount=0.95,
        regional_surcharge_multiplier=1.10,
        supports_explicit_cache=False,
    ),
    "gemini-4-carbon": ModelPricing(
        model_id="gemini-4-carbon",
        input_per_1m_usd=4.00,
        output_per_1m_usd=20.00,
        cache_read_discount=0.95,
        regional_surcharge_multiplier=1.10,
        supports_explicit_cache=False,
    ),
    "gemini-embedding-001": ModelPricing(
        model_id="gemini-embedding-001",
        input_per_1m_usd=0.15,
        output_per_1m_usd=0.0,
        cache_read_discount=0.0,
        regional_surcharge_multiplier=1.10,
        supports_explicit_cache=False,
    ),
}


def _normalize_model_id(model_id: str) -> str:
    cleaned = model_id.strip().lower()
    if "/" in cleaned:
        cleaned = cleaned.rsplit("/", maxsplit=1)[-1]
    return cleaned


def get_model_pricing(model_id: str) -> ModelPricing:
    """Resolve versioned Vertex AI pricing for a GA model ID.

    Raises ValueError if a retired/prohibited model ID is passed.
    """
    normalized = _normalize_model_id(model_id)
    if normalized in PROHIBITED_MODELS:
        raise ValueError(
            f"Retired or prohibited model '{model_id}' is not permitted under SPEC-00/SPEC-04."
        )

    if normalized in MODEL_PRICING_TABLE:
        return MODEL_PRICING_TABLE[normalized]

    for canonical_id, pricing in MODEL_PRICING_TABLE.items():
        if normalized.startswith(f"{canonical_id}-") or normalized.startswith(f"{canonical_id}@"):
            return pricing

    raise KeyError(
        f"Unknown Vertex AI model '{model_id}'. Supported models: {sorted(MODEL_PRICING_TABLE)}"
    )


def estimate_turn_cost_usd(
    model_id: str,
    input_tokens: int,
    output_tokens: int,
    thinking_tokens: int = 0,
    cached_input_tokens: int = 0,
    regional: bool = True,
) -> float:
    """Estimate USD cost for a single Vertex AI model turn.

    - `thinking_tokens` are billed at the model's output rate (SPEC-00 / OBS-SLO-003).
    - `cached_input_tokens` receive a 95% read discount on Gemini 4 (90% on Gemini 3.8).
    - `regional=True` applies the ~10% regional endpoint residency surcharge (`southamerica-east1`).
    """
    if min(input_tokens, output_tokens, thinking_tokens, cached_input_tokens) < 0:
        raise ValueError("Token counts must be non-negative integers.")

    pricing = get_model_pricing(model_id)

    effective_cached = min(cached_input_tokens, input_tokens)
    uncached_input = max(0, input_tokens - effective_cached)
    billable_output = output_tokens + thinking_tokens

    uncached_input_cost = (uncached_input / 1_000_000.0) * pricing.input_per_1m_usd
    cached_input_cost = (effective_cached / 1_000_000.0) * pricing.cached_input_per_1m_usd
    output_cost = (billable_output / 1_000_000.0) * pricing.output_per_1m_usd

    multiplier = pricing.regional_surcharge_multiplier if regional else 1.0
    total_usd = (uncached_input_cost + cached_input_cost + output_cost) * multiplier
    return round(total_usd, 8)


@dataclass(frozen=True, slots=True)
class BudgetDecision:
    """Result of evaluating per-turn or daily cost guardrails (OBS-SLO-003)."""

    action: Literal["allow", "advisory_alert", "throttle_50pct", "reject_429", "abort_turn"]
    reason: str
    utilization_ratio: float


def evaluate_turn_budget(
    cumulative_cost_usd: float,
    cumulative_tokens: int,
    *,
    max_turn_cost_usd: float = 0.35,
    max_turn_tokens: int = 60_000,
) -> BudgetDecision:
    """Enforce hard per-turn cost ($0.35) and token (60,000) circuit breakers."""
    cost_ratio = cumulative_cost_usd / max_turn_cost_usd if max_turn_cost_usd > 0 else 1.0
    token_ratio = cumulative_tokens / max_turn_tokens if max_turn_tokens > 0 else 1.0
    utilization = max(cost_ratio, token_ratio)

    if cumulative_cost_usd > max_turn_cost_usd:
        return BudgetDecision(
            action="abort_turn",
            reason=(
                f"Turn cost ${cumulative_cost_usd:.4f} exceeded hard ceiling "
                f"${max_turn_cost_usd:.2f}."
            ),
            utilization_ratio=round(utilization, 4),
        )
    if cumulative_tokens > max_turn_tokens:
        return BudgetDecision(
            action="abort_turn",
            reason=(
                f"Turn tokens {cumulative_tokens} exceeded hard ceiling {max_turn_tokens}."
            ),
            utilization_ratio=round(utilization, 4),
        )
    return BudgetDecision(
        action="allow",
        reason="Within per-turn cost and token budgets.",
        utilization_ratio=round(utilization, 4),
    )


def evaluate_daily_budget(
    daily_spend_usd: float,
    daily_budget_usd: float,
) -> BudgetDecision:
    """Evaluate 70% advisory, 90% throttle, and 100% HTTP 429 daily budget guardrails."""
    if daily_budget_usd <= 0:
        raise ValueError("daily_budget_usd must be positive.")

    ratio = daily_spend_usd / daily_budget_usd
    if ratio >= 1.0:
        return BudgetDecision(
            action="reject_429",
            reason="100% of daily USD budget consumed; shedding non-health traffic.",
            utilization_ratio=round(ratio, 4),
        )
    if ratio >= 0.90:
        return BudgetDecision(
            action="throttle_50pct",
            reason=">=90% of daily USD budget consumed; enforcing 50% RPM throttle.",
            utilization_ratio=round(ratio, 4),
        )
    if ratio >= 0.70:
        return BudgetDecision(
            action="advisory_alert",
            reason=">=70% of daily USD budget consumed; emit Sev3 FinOps advisory.",
            utilization_ratio=round(ratio, 4),
        )
    return BudgetDecision(
        action="allow",
        reason="Daily spend within normal budget envelope.",
        utilization_ratio=round(ratio, 4),
    )
