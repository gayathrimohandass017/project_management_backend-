from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pymongo.errors import PyMongoError
from redis.exceptions import RedisError
from cryptography.fernet import InvalidToken

from auth import router
from database import initialize_database, client
from redis_db import redis_client


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Check both services before accepting API traffic.
    try:
        initialize_database()
        redis_client.ping()
        yield
    finally:
        client.close()
        redis_client.close()


app = FastAPI(title="Authentication System", lifespan=lifespan)
app.include_router(router)


@app.middleware("http")
async def prevent_caching(request: Request, call_next):
    response = await call_next(request)
    # Authentication responses can contain credentials, QR codes and user data.
    if request.url.path not in ("/docs", "/redoc", "/openapi.json"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    # Remove raw inputs: Pydantic errors may otherwise echo passwords or tokens.
    errors = [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": errors},
                        headers={"Cache-Control": "no-store"})


@app.exception_handler(PyMongoError)
async def mongo_error(request: Request, exc: PyMongoError):
    return JSONResponse(status_code=503, content={"detail": "Database service unavailable"})


@app.exception_handler(RedisError)
async def redis_error(request: Request, exc: RedisError):
    # Never bypass security checks when Redis is unavailable.
    return JSONResponse(status_code=503, content={"detail": "Session service unavailable"})


@app.exception_handler(InvalidToken)
async def encryption_error(request: Request, exc: InvalidToken):
    # A wrong MFA encryption key must not bypass MFA or leak secret material.
    return JSONResponse(status_code=503, content={"detail": "MFA service unavailable"})


@app.get("/")
def home():
    return {"message": "Authentication API is running"}
