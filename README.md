# Personal Data Privacy Agent

A privacy management system designed to help users understand and manage third-party application permissions, identify potential privacy risks and monitor permission changes.

## Project Overview

The project aims to develop a privacy agent using OAuth integrations, permission auditing, privacy-policy analysis and LLM-based reasoning to provide privacy risk assessments and explanations.

## Methodology

| Category | Methodology / Technique |
|---|---|
| Development | Agile Development |
| System Design | Modular Client-Server Architecture |
| Authentication | OAuth 2.0, PKCE (S256), State and Redirect URI Validation |
| Data Security | AES-256-GCM, HTTPS/TLS |
| Permission Auditing | Sensitivity, Access-Level and Application-Purpose Assessment |
| Privacy-Policy Analysis | Policy Retrieval, Text Cleaning and Clause Extraction |
| AI Implementation | Zero-Shot Prompting and Comparative Model Evaluation |
| Risk Assessment | Weighted Risk Scoring and Proportional Weight Adjustment |
| Privacy Monitoring | Historical Permission Comparison and Risk Reassessment |
| Testing | Unit, Integration and End-to-End Testing |
| Evaluation | Precision, Recall, F1-score, Confusion Matrix, Cohen's Kappa and Spearman's Rank Correlation |
| Reproducibility | Git Version Control and Experiment Documentation |

## Technologies

| Category | Technology |
|---|---|
| Frontend | React, TypeScript |
| Backend | Python, FastAPI |
| Database | PostgreSQL (Supabase) |
| Authentication | Supabase Authentication, OAuth 2.0 |
| External APIs | Google, Microsoft and Facebook |
| AI Models | GPT-4.1 mini, Gemini 2.5 Flash, Claude Sonnet |
| Encryption | AES-256-GCM |
| Transport Security | HTTPS/TLS |
| API Security | Rate Limiting, SSRF Protection |
| LLM Security | Prompt Injection Protection |
| API Documentation | Swagger UI |
| Development Environment | Windows 11 |
| Version Control | Git |

## Running the Backend

```bash
cd backend
python -m venv venv
```

Activate the environment in Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Configure the required environment variables, then start the server:

```bash
python -m uvicorn app.main:app --reload
```

## API Documentation

The API is currently available locally during development through FastAPI Swagger UI:

FastAPI Swagger UI: http://127.0.0.1:8000/docs

Health Check: http://127.0.0.1:8000/docs#/default/health_check_health_get <----Current progress

**Deployment:** Planned. The frontend will be deployed using Netlify, while the FastAPI backend will require a separate hosting service. Once deployment is complete, the API documentation will be accessible through the deployed backend URL.

## Project Status

Currently in development. Semester 1 established the backend, database security, initial OAuth integrations and JSON/CSV import functionality. Semester 2 focuses on completing the privacy analysis modules, frontend development, additional input methods, integration and evaluation.
