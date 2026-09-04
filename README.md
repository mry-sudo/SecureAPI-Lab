# SecureAPI Lab

## About

SecureAPI Lab is a cybersecurity project focused on API security.

The project aims to analyze common API security issues and demonstrate secure API development practices.

## Technologies

- Python
- FastAPI
- PostgreSQL
- SQLAlchemy
- JWT
- bcrypt
- Pytest
- Git & GitHub

## Security Features

- JWT-based authentication
- Role-Based Access Control (RBAC)
- Admin-only protected endpoints
- Password hashing with bcrypt
- Input validation with Pydantic
- Duplicate username protection
- Secure API responses without password hashes
- Security logging for login and critical operations
- Failed login attempt logging
- Automated API tests with Pytest

## How to Run

1. Clone the repository:

```bash
git clone https://github.com/mry-sudo/SecureAPI-Lab.git
cd SecureAPI-Lab
```

2. Create and activate a virtual environment:

```bash
python -m venv venv
venv\Scripts\activate
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Create a `.env` file inside the `backend` directory and configure the required environment variables:

```env
DATABASE_URL=your_database_url
JWT_SECRET_KEY=your_secret_key
```

5. Start the API:

```bash
uvicorn backend.main:app --reload
```

6. Open Swagger UI in your browser at `http://127.0.0.1:8000/docs`.

## Tests

Automated API tests are implemented using Pytest.

Run the tests from the project root directory:

```bash
python -m pytest -v
```

The tests currently verify:

- Home endpoint returns a successful response
- Invalid login attempts return `401 Unauthorized`
- Accessing protected user endpoints without a token returns `401 Unauthorized`