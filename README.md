
# CodeAlpha_DataLeakDetection

## Cloud Computing Internship — Task 2  
**Detecting Data Leaks Using SQL Injection (Secure Cloud Application)**

This project is a **cloud-hosted backend application** that demonstrates how data leaks caused by SQL injection can be **detected, blocked, and prevented**, while ensuring **secure storage of sensitive information** using modern cryptography and access control.

It fulfills **Task 2** of the CodeAlpha Cloud Computing internship.

**Live Deployment (Google Cloud Run):**  
https://codealpha-dataleak-989811288357.me-central1.run.app

---

## 📌 Project Objectives

- Prevent SQL injection attacks using secure query practices
- Detect and block malicious SQL injection attempts in real time
- Secure sensitive user data using **AES-256-GCM encryption**
- Implement a **capability-based access control mechanism**
- Demonstrate a **double-layer security model**
- Deploy the system on the cloud with minimal client-side requirements

---

## 🧱 System Architecture

**Backend**
- Node.js + Express
- PostgreSQL (managed Cloud SQL)
- Docker (containerized)
- Google Cloud Run (serverless)

**Security Layers**
1. Input validation + SQL injection detection middleware
2. Parameterized SQL queries (prepared statements)
3. AES-256-GCM encryption for sensitive fields
4. JWT-based authentication
5. Capability-token–based admin access
6. Rate limiting and security headers

---

## 🔐 Security Features Explained

### 1) SQL Injection Prevention
- All database queries use **parameterized queries**
- No raw string interpolation is used in SQL statements

### 2) SQL Injection Detection
- Middleware (`sqlInjectionDetect.js`) inspects user input for common SQLi patterns such as:
  - `' OR 1=1`
  - `--`
  - `UNION SELECT`
- When detected, the request is blocked and logged

### 3) AES-256-GCM Encryption
- Sensitive user data is encrypted before being stored in the database
- Uses:
  - 256-bit encryption key (from environment variables)
  - Random IV per encryption
  - Authentication tag for integrity

### 4) Capability-Based Access Control
- Admin endpoints require an `X-Capability` header
- Capability tokens are:
  - High-entropy
  - Hashed with SHA-256 before storage
- Prevents unauthorized data export even from authenticated users

### 5) Double-Layer Security Model
- SQL injection protection + encryption
- Authentication + capability authorization

---

## 📂 Project Structure

```
.
│ .env.example
│ docker-compose.yml
│ Dockerfile
│ package.json
│ README.md
│
└── src
    ├── app.js
    ├── server.js
    ├── db.js
    ├── config.js
    │
    ├── crypto
    │   ├── aesGcm.js
    │   └── hash.js
    │
    ├── middleware
    │   ├── auth.js
    │   ├── capability.js
    │   ├── sqlInjectionDetect.js
    │   ├── rateLimit.js
    │   └── validate.js
    │
    ├── routes
    │   ├── auth.js
    │   ├── me.js
    │   ├── admin.js
    │   └── demo.js
    │
    └── sql
        └── schema.sql
```

---

## ⚙️ Environment Variables

Create a `.env` file using the provided example:

```
DATABASE_URL=postgres://postgres:postgres@db:5432/app
JWT_SECRET=your_jwt_secret
DATA_KEY_BASE64=base64_encoded_32_byte_key
ADMIN_CAPABILITY_TOKEN=high_entropy_random_token
BLOCK_SQLI=true
ENABLE_VULNERABLE_DEMO=false
ALLOW_PLAINTEXT_EXPORT=false
```

⚠️ **Never commit real secrets to GitHub.**

---

## 🚀 Running the Project Locally

### Prerequisites
- Docker
- Docker Compose

### Start the application
```
docker compose up --build
```

The API will be available at:
```
http://localhost:3000
```

The database schema is initialized automatically in local Docker.

---

## ☁️ Cloud Deployment (Google Cloud Run)

- The application is deployed as a serverless container
- Uses **Google Cloud Run + Cloud SQL**
- Scales to zero when idle
- Accessible publicly over HTTPS

Users only need a browser or HTTP client — **no local setup required**.

---

## 🔄 API Usage Examples

### Register a user
```
POST /auth/register
{
  "email": "user@example.com",
  "password": "password123"
}
```

### Login
```
POST /auth/login
```

Returns a JWT token.

---

### Store encrypted secret
```
POST /me/secret
Authorization: Bearer <JWT>
{
  "secret": "my sensitive data"
}
```

---

### Retrieve decrypted secret
```
GET /me/secret
Authorization: Bearer <JWT>
```

---

## 🧪 SQL Injection Demo

### Safe endpoint (protected)
```
GET /demo/safe-search?q=' OR 1=1 --
```

Response:
```
400 Bad Request
Potential SQL injection payload detected
```

### Vulnerable endpoint (demo only)
Enabled only if:
```
ENABLE_VULNERABLE_DEMO=true
```

```
GET /demo/vulnerable-search?q=' OR 1=1 --
```

This endpoint demonstrates how data leaks can occur **without** protection.

---

## 🛡 Admin Export (Capability Protected)

```
GET /admin/export-users
X-Capability: <capability-token>
```

- Returns user metadata and encrypted fields only
- Plaintext export is disabled by default

---

## 📜 Notes

- Vulnerable demo endpoints are disabled by default
- Capability tokens must be long and random
- Designed for educational and demonstration purposes

---

## 📜 License
Educational use only.
