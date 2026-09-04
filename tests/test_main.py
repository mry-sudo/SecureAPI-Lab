from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)

def test_home():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "message": "Secure Lab is running!"
    }

def test_invalid_route():
    response = client.post(
        "/login",
        json={
            "username": "invalid_user",
            "password": "invalid_password"
        }
    )    

    assert response.status_code == 401
    assert response.json() == {
        "detail": "Invalid username or password"
    }

def test_users_without_token():
    response = client.get("/users")

    assert response.status_code == 401
