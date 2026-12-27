"""Windows fiber and Fiber Local Storage (FLS) analysis for Volatility 3."""

# Keep the original AKBFiberScan import available to existing scripts.
from .plugin import AKBFiberScan, FiberScan, FlsScan

__all__ = ["AKBFiberScan", "FiberScan", "FlsScan"]
