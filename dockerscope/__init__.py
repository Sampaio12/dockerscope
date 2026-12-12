"""DockerScope — Dockerfile & Compose analyzer, linter and security scorer.

Pure Python, zero dependencies. Parses Dockerfiles and docker-compose files,
applies a rule engine (security, reproducibility, best practice), computes a
0-100 score with a letter grade, and renders text / JSON / HTML reports.
"""

__version__ = "1.0.0"
__author__ = "Marcelo Sampaio"

from .models import Finding, Instruction, Stage

__all__ = ["__version__", "Finding", "Instruction", "Stage"]
