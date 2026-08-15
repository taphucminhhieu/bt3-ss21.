from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
import bcrypt
import jwt

app = FastAPI()

SECRET_KEY = "okokokokokokokoadw"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

security = HTTPBearer()

fake_db = []


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8)
    full_name: str


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))


def create_access_token(data: dict, expires_minutes: int) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token đã hết hạn")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token không hợp lệ")


@app.post("/auth/register")
def register(user_data: RegisterRequest):
    for user in fake_db:
        if user["email"] == user_data.email:
            raise HTTPException(
                status_code=400, detail="Email đã tồn tại trong hệ thống")

    new_id = len(fake_db) + 1
    hashed_pwd = hash_password(user_data.password)

    new_user = {
        "id": new_id,
        "email": user_data.email,
        "password_hash": hashed_pwd,
        "full_name": user_data.full_name,
        "role": "student",
        "is_active": True
    }
    fake_db.append(new_user)

    return {
        "message": "Đăng ký tài khoản thành công",
        "data": {
            "id": new_user["id"],
            "email": new_user["email"],
            "full_name": new_user["full_name"],
            "role": new_user["role"],
            "is_active": new_user["is_active"]
        }
    }


@app.post("/auth/login")
def login(login_data: LoginRequest):
    user = next((u for u in fake_db if u["email"] == login_data.email), None)
    error_response = HTTPException(
        status_code=400, detail="Email hoặc mật khẩu không chính xác")

    if not user:
        raise error_response

    if not verify_password(login_data.password, user["password_hash"]):
        raise error_response

    if not user["is_active"]:
        raise HTTPException(status_code=400, detail="Tài khoản đã bị khóa")

    token_payload = {
        "sub": user["email"],
        "user_id": user["id"],
        "role": user["role"]
    }
    access_token = create_access_token(
        token_payload, expires_minutes=ACCESS_TOKEN_EXPIRE_MINUTES)

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60
    }


@app.get("/auth/me")
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    payload = decode_access_token(token)
    user_id = payload.get("user_id")

    user = next((u for u in fake_db if u["id"] == user_id), None)

    if not user or not user["is_active"]:
        raise HTTPException(
            status_code=401, detail="Không tìm thấy người dùng hoặc tài khoản bị khóa")

    return {
        "id": user["id"],
        "email": user["email"],
        "full_name": user["full_name"],
        "role": user["role"],
        "is_active": user["is_active"]
    }
