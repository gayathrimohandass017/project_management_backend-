import os
from pathlib import Path

from dotenv import load_dotenv
from cryptography.fernet import Fernet

load_dotenv(Path(__file__).resolve().parent / ".env")

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
DB_NAME = os.getenv("DB_NAME", "auth_db")
REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
REDIS_DB = int(os.getenv("REDIS_DB", "0"))
REDIS_PREFIX = os.getenv("REDIS_PREFIX", "auth:v2:")
SECRET_KEY = os.environ["SECRET_KEY"]
MFA_ENCRYPTION_KEY = os.environ["MFA_ENCRYPTION_KEY"]
ALGORITHM = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "5"))
REFRESH_TOKEN_EXPIRE_SECONDS = int(os.getenv("REFRESH_TOKEN_EXPIRE_SECONDS", "3600"))
MAX_SESSION_SECONDS = int(os.getenv("MAX_SESSION_SECONDS", "86400"))
MFA_SETUP_SECONDS = int(os.getenv("MFA_SETUP_SECONDS", "600"))
MFA_CHALLENGE_SECONDS = int(os.getenv("MFA_CHALLENGE_SECONDS", "300"))
MFA_ISSUER = os.getenv("MFA_ISSUER", "Authentication System")

if ALGORITHM != "HS256" or len(SECRET_KEY.encode()) < 32:
    raise ValueError("Use HS256 and a random SECRET_KEY of at least 32 bytes.")
Fernet(MFA_ENCRYPTION_KEY.encode())
if min(ACCESS_TOKEN_EXPIRE_MINUTES, REFRESH_TOKEN_EXPIRE_SECONDS,
       MAX_SESSION_SECONDS, MFA_SETUP_SECONDS, MFA_CHALLENGE_SECONDS) <= 0:
    raise ValueError("All expiration settings must be positive.")
