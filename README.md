# Sentinel Threat Detection

A full-stack cybersecurity dashboard for URL/domain analysis, incident triage, and source-linked dataset ingestion.

## Stack

- React + Vite
- Node.js + Express
- MongoDB Atlas
- Hugging Face inference
- Zenodo and Hugging Face datasets
- Vercel

## Features

- URL/domain heuristic analysis
- Optional Hugging Face classification
- Severity and confidence scoring
- Explainable indicators
- Incident dashboard and filtering
- MongoDB incident persistence
- Configurable dataset ingestion
- Input validation, rate limits, CORS, and security headers

## Local setup

```bash
npm install
cp .env.example .env
npm run dev
```

Without MongoDB or a Hugging Face token, the app uses in-memory incident handling and deterministic heuristics.

## Environment

```text
MONGODB_URI=
MONGODB_DB=sentinel_security
HF_API_TOKEN=
HF_CLASSIFICATION_MODEL=pirocheto/phishing-url
ZENODO_QUERY=intrusion detection dataset
HF_DATASET_ID=pirocheto/phishing-url
HF_DATASET_CONFIG=default
HF_DATASET_SPLIT=train
HF_DATASET_MAX_ROWS=500
ALLOWED_ORIGINS=http://localhost:5173
```

## Dataset ingestion

```bash
npm run ingest
```

The ingestion script imports Zenodo records and rows from a configured Hugging Face dataset into MongoDB. Review each dataset's license and model card before production use.

## API

```text
GET  /api/health
POST /api/analyze
POST /api/network/events
GET  /api/network/summary
GET  /api/incidents
PATCH /api/incidents/:id/status
GET  /api/datasets
```

Example:

```json
{
  "target": "https://login-secure-account.example",
  "type": "url"
}
```

Incident filters support `limit`, `severity`, and `status`. Example status update:

```json
{
  "status": "investigating"
}
```

Network event ingestion accepts 1-100 events per request. Example:

```json
{
  "events": [{
    "timestamp": "2026-12-15T12:00:00Z",
    "sourceIp": "10.24.8.14",
    "destinationIp": "192.0.2.12",
    "protocol": "TCP",
    "destinationPort": 445,
    "bytesSent": 120000,
    "bytesReceived": 5000,
    "durationMs": 1200,
    "action": "allowed",
    "flags": "SYN"
  }]
}
```

## Deployment

Set the environment variables in Vercel, then deploy:

```bash
vercel
```

This project provides heuristic and model-assisted risk signals. It does not replace SIEM platforms, endpoint protection, threat-intelligence services, or professional incident response.
