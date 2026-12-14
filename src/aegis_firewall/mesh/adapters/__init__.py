"""Deployment profile adapters for the decoupled `mesh` submodule."""

from .mcp_edge import verify_mcp_hop
from .service_edge import verify_service_hop

__all__ = ["verify_mcp_hop", "verify_service_hop"]
