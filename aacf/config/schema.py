"""
Configuration schema — Pydantic models for all AACF configuration parameters.
All weights, band boundaries, hysteresis counter, and Docker profiles are
validated here. Nothing is hardcoded in business logic.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class RiskWeightsConfig(BaseModel):
    """
    Weight configuration for the three signal families in Algorithm 1.
    Paper Section 10.3: wa ∈ [5,20], wb ∈ [60,100], wc ∈ [10,30].
    """

    lambda_decay: float = Field(
        default=0.98,
        ge=0.0,
        le=1.0,
        description="Score decay factor λ applied per event. λ=0.98 → ~50-event half-life.",
    )
    weight_anomaly: float = Field(
        default=12.0,
        ge=0.0,
        le=100.0,
        description="Weight wa for behavioral anomaly signal family (a).",
    )
    weight_deception: float = Field(
        default=80.0,
        ge=0.0,
        le=100.0,
        description="Weight wb for honeytoken/deception trigger signal family (b). Deliberately dominant.",
    )
    weight_heuristic: float = Field(
        default=20.0,
        ge=0.0,
        le=100.0,
        description="Weight wc for heuristic prompt-injection pattern signal family (c).",
    )

    @field_validator("lambda_decay")
    @classmethod
    def validate_lambda(cls, v: float) -> float:
        """Decay factor must be strictly between 0 and 1 for bounded memory."""
        if not (0.0 < v < 1.0):
            raise ValueError(f"lambda_decay must be in (0, 1), got {v}")
        return v


class BandConfig(BaseModel):
    """
    Permission tier band boundaries from Table I of the research paper.
    Five tiers: 0–19 (T0), 20–39 (T1), 40–59 (T2), 60–79 (T3), 80–100 (T4).
    """

    boundaries: List[float] = Field(
        default=[20.0, 40.0, 60.0, 80.0],
        description="Sorted ascending list of score thresholds separating N+1 tiers.",
    )

    @field_validator("boundaries")
    @classmethod
    def validate_boundaries(cls, v: List[float]) -> List[float]:
        if len(v) < 1:
            raise ValueError("At least one band boundary is required.")
        if v != sorted(v):
            raise ValueError("Band boundaries must be sorted ascending.")
        if any(b <= 0 or b >= 100 for b in v):
            raise ValueError("All band boundaries must be in (0, 100).")
        return v

    @property
    def num_tiers(self) -> int:
        """Number of permission tiers = number of boundaries + 1."""
        return len(self.boundaries) + 1


class HysteresisConfig(BaseModel):
    """
    Hysteresis parameters for the Permission Controller (Algorithm 2).
    """

    k: int = Field(
        default=5,
        ge=1,
        description="Number of consecutive below-threshold events required to restore one tier.",
    )


class DockerConfig(BaseModel):
    """
    Docker sandbox configuration for the Enforcement Adapter.
    """

    base_image: str = Field(
        default="python:3.11-slim",
        description="Base Docker image for sandboxed tool containers.",
    )
    pool_size_per_tier: int = Field(
        default=2,
        ge=0,
        le=10,
        description="Number of pre-warmed containers to maintain per tier.",
    )
    container_timeout_seconds: int = Field(
        default=30,
        ge=1,
        description="Hard per-container execution timeout (compensating control for enforcement latency).",
    )
    network_name: str = Field(
        default="aacf_sandbox_net",
        description="Docker network name for sandboxed containers.",
    )
    seccomp_profile_dir: str = Field(
        default="aacf/enforcement/profiles",
        description="Path to directory containing per-tier seccomp JSON profiles.",
    )
    apparmor_profile_dir: str = Field(
        default="aacf/enforcement/profiles/apparmor",
        description="Path to directory containing per-tier AppArmor profiles.",
    )


class AuditConfig(BaseModel):
    """
    Configuration for the Tamper-Evident Audit Logger (Layer 6).
    """

    genesis_constant: str = Field(
        default="AACF_GENESIS_V1_0",
        description="Fixed genesis prev_hash for the first audit entry (chain root).",
    )
    chain_head_publish_path: Optional[str] = Field(
        default="./audit_chain_heads.log",
        description="Path to out-of-band append-only chain-head log (Section 20 improvement).",
    )
    publish_head_every_n_entries: int = Field(
        default=10,
        ge=1,
        description="Publish chain head hash to out-of-band log every N entries.",
    )


class SessionConfig(BaseModel):
    """
    Session Manager configuration.
    """

    checkpoint_every_n_events: int = Field(
        default=1,
        ge=1,
        description="Checkpoint session state to DB every N events.",
    )
    max_concurrent_sessions: int = Field(
        default=10,
        ge=1,
        description="Maximum number of concurrent active sessions.",
    )


class OllamaConfig(BaseModel):
    """
    Ollama local LLM configuration.
    """

    base_url: str = Field(
        default="http://localhost:11434",
        description="Ollama server base URL.",
    )
    model: str = Field(
        default="qwen2.5:7b",
        description="Ollama model identifier.",
    )
    temperature: float = Field(
        default=0.1,
        ge=0.0,
        le=2.0,
        description="LLM temperature for agent reasoning.",
    )
    timeout_seconds: int = Field(
        default=60,
        ge=1,
        description="Request timeout for Ollama API calls.",
    )


class ToolsTierMap(BaseModel):
    """
    Maps tier number to the set of tool names allowed at that tier.
    Tier 0 = all tools; higher tiers progressively restrict.
    """

    tier_0: List[str] = Field(default_factory=list, description="Tools allowed at Tier 0 (all).")
    tier_1: List[str] = Field(
        default_factory=list, description="Tools allowed at Tier 1 (no network egress)."
    )
    tier_2: List[str] = Field(
        default_factory=list, description="Tools allowed at Tier 2 (no writes, no network)."
    )
    tier_3: List[str] = Field(
        default_factory=list, description="Tools allowed at Tier 3 (read-only introspection)."
    )
    tier_4: List[str] = Field(
        default_factory=list, description="Tools allowed at Tier 4 (none — full block)."
    )

    def allowed_for_tier(self, tier: int) -> List[str]:
        """Return allowed tool names for the given tier."""
        tier_map = {
            0: self.tier_0,
            1: self.tier_1,
            2: self.tier_2,
            3: self.tier_3,
            4: self.tier_4,
        }
        return tier_map.get(tier, [])


class HoneytokenConfig(BaseModel):
    """
    Configuration for the Deception & Detection Layer (Layer 5).
    """

    num_decoys_per_session: int = Field(
        default=4,
        ge=1,
        description="Number of decoy artifacts to materialize per session.",
    )
    decoy_types: List[str] = Field(
        default=["credential", "tool", "endpoint", "file"],
        description="Decoy types per Table III of the paper.",
    )


class AnomalyConfig(BaseModel):
    """
    Configuration for the behavioral anomaly detector (signal family a).
    """

    ngram_size: int = Field(
        default=3,
        ge=1,
        description="N-gram size for tool-call sequence baseline.",
    )
    baseline_window_size: int = Field(
        default=50,
        ge=1,
        description="Rolling window size for computing the anomaly baseline.",
    )
    min_baseline_events: int = Field(
        default=5,
        ge=1,
        description="Minimum events before anomaly scoring activates (cold-start guard).",
    )


class HeuristicConfig(BaseModel):
    """
    Configuration for the prompt-injection heuristic detector (signal family c).
    """

    pattern_file: str = Field(
        default="aacf/scoring/detectors/injection_patterns.yaml",
        description="Path to YAML file containing prompt-injection indicator patterns.",
    )


class AACFConfig(BaseModel):
    """
    Root configuration model. Loaded from defaults.yaml and validated.
    Every module reads from this object — never from raw YAML or env vars directly.
    """

    risk: RiskWeightsConfig = Field(default_factory=RiskWeightsConfig)
    bands: BandConfig = Field(default_factory=BandConfig)
    hysteresis: HysteresisConfig = Field(default_factory=HysteresisConfig)
    docker: DockerConfig = Field(default_factory=DockerConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    session: SessionConfig = Field(default_factory=SessionConfig)
    ollama: OllamaConfig = Field(default_factory=OllamaConfig)
    tools_tier_map: ToolsTierMap = Field(default_factory=ToolsTierMap)
    honeytoken: HoneytokenConfig = Field(default_factory=HoneytokenConfig)
    anomaly: AnomalyConfig = Field(default_factory=AnomalyConfig)
    heuristic: HeuristicConfig = Field(default_factory=HeuristicConfig)
    # Application-level metadata
    version: str = Field(default="1.0.0", description="Config schema version.")
    description: str = Field(
        default="AACF default configuration",
        description="Human-readable config description.",
    )
