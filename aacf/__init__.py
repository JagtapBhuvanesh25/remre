"""
AACF — Adaptive AI Containment Framework
=========================================
Phase 2 Implementation of the research paper:
"Adaptive AI Containment Framework with Dynamic Risk Scoring and
Behavior-Based Permission Control for Autonomous LLM Agents"

Six-layer architecture:
  Layer 1 — Behavioral Observation (Tool Call Interceptor)
  Layer 2 — Dynamic Risk Scoring Engine
  Layer 3 — Behavior-Based Permission Controller
  Layer 4 — Containment Enforcement (Docker/seccomp/AppArmor)
  Layer 5 — Deception & Detection (Honeytokens)
  Layer 6 — Tamper-Evident Audit Logger
"""

__version__ = "1.0.0"
__author__ = "AACF Research Team"
