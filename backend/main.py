#uvicorn main:app --reload
#& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -U postgres -d secureapi 
from passlib.context import CryptContext
from fastapi import FastAPI,HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from sqlalchemy import text
from backend.database import engine
from dotenv import load_dotenv
from datetime import datetime, timedelta, timezone
import os
import jwt
import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"  
)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger(__name__)

pwd_context = CryptContext(schemes =["bcrypt"], deprecated="auto")

load_dotenv()

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
ALGORITHM = "HS256"

def hash_password(password: str):
    return pwd_context.hash(password)

def verify_password(plain_password: str,hashed_password: str):
    return pwd_context.verify(plain_password,hashed_password)

def create_access_token(username:str):
    expire = datetime.now(timezone.utc) + timedelta(minutes=30)

    data = {"sub": username,
            "exp":expire
            }

    token = jwt.encode(
        data,
        JWT_SECRET_KEY,
        algorithm=ALGORITHM
    )

    return token

app = FastAPI() 

security = HTTPBearer()

def get_current_user(
        credentials: HTTPAuthorizationCredentials = Depends(security)
):
    token = credentials.credentials

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[ALGORITHM]
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )

    username= payload.get("sub")

    return username

def require_admin(
        username: str = Depends(get_current_user) 
):
    with engine.connect() as connection:
        result = connection.execute(
            text(
                "SELECT role "
                "FROM users "
                "WHERE username = :username "
            ),
            {"username": username} 
        )
        db_user = result.fetchone()
        if not db_user or db_user.role != "admin":
            raise HTTPException(
                status_code=403,
                detail="Admin access required"  
        )
    return username    

class UserCreate(BaseModel):
    username: str = Field(
        min_length=3,
        max_length=30,
        pattern=r"^[a-zA-Z0-9_]+$"
    )    
    password: str = Field(
        min_length=8,
        max_length=72 
    )

class UserUpdate(BaseModel):
    username: str = Field(
        min_length=3,
        max_length=30,
        pattern=r"^[a-zA-Z0-9_]+$"
    )    

class UserResponse(BaseModel):
    id:int
    username:str
    role:str

class LoginUser(BaseModel):
    username: str
    password: str  

@app.get("/")
def home():
    return {"message": "Secure Lab is running!"}

@app.get("/users", response_model=list[UserResponse])
def get_users(
    username: str = Depends(require_admin)
):
    with engine.connect() as connection:
        result = connection.execute(
            text("SELECT id, username, role FROM users")
        )
        users = [dict(row._mapping) for row in result]

    return users

def validate_password(password:str):
    has_letter = any(char.isalpha() for char in password)
    has_number = any(char.isdigit() for char in password)

    if not has_letter or not has_number:
        raise HTTPException(
            status_code=400,
            detail="Password must contain at least one letter and number"
        )

@app.post("/login")
def login(user: LoginUser):
    with engine.connect() as connection:
        result = connection.execute(
            text(
                "SELECT id, username, password_hash "
                "FROM users "
                "WHERE username = :username "
            ),
            {"username": user.username}
        )
        db_user = result.fetchone()

        if not db_user:
            logger.warning(f"Failed login attempt for username: {user.username}")

            raise HTTPException(
                status_code = 401,
                detail="Invalid username or password"
            )
        if not verify_password(user.password, db_user.password_hash):
            logger.warning(f"Failed login attempt for username: {user.username}")
            
            raise HTTPException(
                status_code=401,
                detail="Invalid username or password"
            )     
        
        access_token = create_access_token(db_user.username)

        logger.info(f"User logged in:{db_user.username}")

        return {
            "access_token": access_token,
            "token_type": "bearer"
        }

    
@app.get("/profile")
def profile(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):

    token = credentials.credentials

    try:
        payload = jwt.decode(
        token,
        JWT_SECRET_KEY,
        algorithms=[ALGORITHM]
    )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code = 401,
            detail = "Invalid or expired token"
        )    

    username = payload.get("sub")

    return {"username": username}

@app.post("/users", response_model=UserResponse)
def create_user(user: UserCreate):
    validate_password(user.password)
    hashed_password = hash_password(user.password)
    with engine.begin() as connection:
        check_user = connection.execute(
            text(
                "SELECT id "
                "FROM users "
                "WHERE username = :username"
            ),
            {"username": user.username}
        )

        existing_user = check_user.fetchone()

        if existing_user:
            raise HTTPException(
                status_code=409,
                detail="Username already exists"
            )
        result = connection.execute(
            text(
                "INSERT INTO users (username, password_hash) "
                "VALUES (:username, :password_hash) "
                "RETURNING id, username, role"
            ),
            {"username" : user.username,
             "password_hash" : hashed_password
            }
            
        )
        new_user = dict(result.fetchone()._mapping)
        logger.info(f"New user created: {user.username}")
    return new_user

@app.delete("/users/{user_id}")
def delete_user(
    user_id: int,
    username: str = Depends(require_admin)
    ):
    with engine.begin() as connection:
        result = connection.execute(
            text(
                "DELETE FROM users "
                "WHERE id = :user_id "
                "RETURNING id"
            ),
            {"user_id": user_id}
        )

        deleted_user = result.fetchone()

        if not deleted_user:
            raise HTTPException(
                status_code=404,
                detail="User not found"
            )
    logger.info(f"User deleted: ID {user_id} by admin {username}")   

    return {"message": "User deleted"}

@app.put("/users/{user_id}",response_model=UserResponse)
def update_user(
    user_id: int, 
    user: UserUpdate,
    username: str = Depends(require_admin)):
    with engine.begin() as connection:
        result = connection.execute(
            text(
                "UPDATE users "
                "SET username = :username "
                "WHERE id = :user_id "
                "RETURNING id, username, role "
            ),
            {
                "username": user.username,
                "user_id": user_id
            }
        )

        updated_user = result.fetchone()

        if not updated_user:
            raise HTTPException(
                status_code=404,
                detail="User not found"
            )

    return dict(updated_user._mapping)
    
@app.get("/admin")
def admin_panel(
    username: str = Depends(require_admin)
):
    return {"message": "Welcome admin"}

@app.get("/users/{user_id}", response_model=UserResponse)
def get_user(user_id: int):
    with engine.connect() as connection:
        result = connection.execute(
            text(
                "SELECT id, username, role "
                "FROM users "
                "WHERE id = :user_id"
            ),
            {"user_id":user_id}
        )        

        user = result.fetchone()

        if not user:
            raise HTTPException(
                status_code = 404,
                detail= "User not found"
            )
    return dict(user._mapping)    





    
