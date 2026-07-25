"""
GarudaAI RBAC DB Re-export Module
Re-exports rbac_db from backend.middleware.database.rbac_db
"""

try:
    from backend.middleware.database.rbac_db import *
except ImportError:
    from middleware.database.rbac_db import *
