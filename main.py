from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from jose import jwt, JWTError
from datetime import datetime, timedelta
import bcrypt
import json
import os

app = FastAPI(title="FastAPI JWT Auth")

USERS_FILE = "users.json"
PRODUCTS_FILE = "products.json"
SECRET_KEY = "change-this-secret-key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

security = HTTPBearer()

class User(BaseModel):
    username: str
    password: str

class Product(BaseModel):
    name: str
    price: float


def load_json(file_name):
    if not os.path.exists(file_name):
        return []
    with open(file_name, 'r') as f:
        try:
            return json.load(f)
        except:
            return []


def save_json(file_name, data):
    with open(file_name, 'w') as f:
        json.dump(data, f, indent=4)


def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({'exp': expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get('sub')
        if not username:
            raise HTTPException(status_code=401, detail='Invalid token')
        return username
    except JWTError:
        raise HTTPException(status_code=401, detail='Invalid token')

@app.post('/signup')
def signup(user: User):
    users = load_json(USERS_FILE)

    if any(u['username'] == user.username for u in users):
        raise HTTPException(status_code=400, detail='Username already exists')

    hashed = bcrypt.hashpw(user.password.encode(), bcrypt.gensalt()).decode()

    users.append({
        'username': user.username,
        'password': hashed
    })

    save_json(USERS_FILE, users)

    return {'message': 'User registered successfully'}

@app.post('/login')
def login(user: User):
    users = load_json(USERS_FILE)

    db_user = next((u for u in users if u['username'] == user.username), None)

    if not db_user or not bcrypt.checkpw(user.password.encode(), db_user['password'].encode()):
        raise HTTPException(status_code=401, detail='Invalid credentials')

    token = create_access_token({'sub': user.username})

    return {
        'access_token': token,
        'token_type': 'bearer'
    }

@app.get('/me')
def get_me(username: str = Depends(verify_token)):
    return {'username': username}

@app.post('/products')
def add_product(product: Product, username: str = Depends(verify_token)):
    products = load_json(PRODUCTS_FILE)

    item = {
        'id': len(products) + 1,
        'name': product.name,
        'price': product.price,
        'created_by': username
    }

    products.append(item)
    save_json(PRODUCTS_FILE, products)

    return item

@app.get('/products')
def get_products(username: str = Depends(verify_token)):
    return load_json(PRODUCTS_FILE)
