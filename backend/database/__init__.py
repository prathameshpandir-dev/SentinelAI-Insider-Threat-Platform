"""
GarudaAI Database Layer Compatibility Package
Re-exports database operations from backend.middleware.database
"""

try:
    from backend.middleware.database import *
except ImportError:
    from middleware.database import *
