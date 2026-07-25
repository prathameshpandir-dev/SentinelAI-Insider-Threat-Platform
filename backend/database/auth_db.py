"""
GarudaAI Auth DB Re-export Module
Re-exports auth_db from backend.middleware.database.auth_db
"""

try:
    from backend.middleware.database.auth_db import *
except ImportError:
    from middleware.database.auth_db import *
