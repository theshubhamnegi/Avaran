# Avaran — AI-Based Privacy Risk Detector & Zero-Exposure LLM Proxy

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Streamlit](https://img.shields.io/badge/UI-Streamlit-red.svg)](https://streamlit.io/)
[![Google Gemini API](https://img.shields.io/badge/LLM-Google%20Gemini-green.svg)](https://ai.google.dev/)
[![LiteRT-LM](https://img.shields.io/badge/Local%20AI-LiteRT--LM%20Gemma-orange.svg)](https://ai.google.dev/edge/litert)

**Avaran** (*आवरण* — *"Protective Veil"*) is an intelligent privacy middleware and Data Loss Prevention (DLP) proxy. It sits between the user interface and external Large Language Models (Google Gemini), scanning text and `.txt` documents for sensitive information, scoring privacy risks, performing permanent redactions, auditing regulatory compliance (GDPR, HIPAA, PCI-DSS), and enabling **zero-exposure LLM interactions** via on-device dummy data substitution and reversible response rehydration.

---

## 1. Key Capabilities

### 🔍 1. Hybrid Sensitive Information Detection
- **Deterministic Checksum & Pattern Validation**:
  - Credit Card numbers with **Luhn Checksum** validation.
  - International Bank Account Numbers (IBAN) with **Modulo-97** validation.
  - US Social Security Numbers (SSN) with prohibited prefix rejection (`000`, `666`, `900+`).
  - RFC 5322 Email regex and international phone number validation (`phonenumbers`).
  - Cloud API Keys, GitHub tokens, and JWT secrets.
- **Contextual NLP & NER**:
  - Full names, physical addresses, organizations, and medical conditions via Microsoft Presidio & Spacy (`en_core_web_sm`), with a built-in heuristic fallback.
- **Overlap Resolution**: Prioritizes specific high-severity entity types over generic numbers or spans.

### 📊 2. Analytical Risk Scoring
- Normalized Document Risk Score ($0 - 100$) with `CRITICAL`, `HIGH`, `MEDIUM`, and `LOW` severity tiers.
- **Co-Occurrence Multipliers**: Escalates risk by $1.35\times$ when personal identities appear alongside financial or secret credentials (identity-theft risk), and $1.20\times$ for broad multi-category exposure.

### ✂️ 3. Interactive Redaction Studio
- **Black-Box Masking**: `████ ████` (preserves character length and whitespace).
- **Categorical Tags**: `[REDACTED: CREDIT CARD]`, `[REDACTED: US SSN]`.
- **Contextual Partial Masking**: E.g., `****-****-****-0366`, `***-**-6789`, `j***e@domain.com`.
- **Selective Redaction**: Scrollable entity checklist to exempt false positives before export.
- **One-Click Export**: Instant download of redacted `.txt` documents.

### 📋 4. Regulatory Privacy Compliance Audits
- Automated evaluation against **GDPR** (Articles 4 & 9), **HIPAA Safe Harbor** (18 identifiers), and **PCI-DSS** (Requirement 3.4 Cardholder PAN).
- Generates immutable SHA-256 document fingerprints and exportable audit reports in **Markdown (`.md`)** and **JSON (`.json`)**.

### 🛡️ 5. Reversible Zero-Exposure LLM Gateway (Gemini + Local Gemma Fallback)
- **On-Device Dummy Surrogate Generation**:
  - Uses local **LiteRT-LM Gemma** (`.litertlm`, auto-discovered from `models/`) or semantic **Faker** fallback to replace real PII with realistic surrogates matching name structure (single-word vs. full name).
- **In-Memory Ephemeral Session Vault**:
  - Thread-safe bidirectional mapping (`Real PII` $\leftrightarrow$ `Dummy Surrogate`) with auto-expiring TTL (default: 15 minutes) and **zero disk persistence**.
- **Resilient Dual-LLM Execution**:
  - **Primary**: Dispatches sanitized dummy prompts to **Google Gemini API** (`v1beta` with automatic inline-instruction fallback).
  - **Automatic Fallback**: If Gemini is unavailable (no API key / offline) or returns an error (e.g., quota exceeded / invalid key), automatically switches to the **on-device `.litertlm` Gemma model**.
- **Response Rehydrator**:
  - Restores original real values into the LLM's response (handling full names, first-name salutations, last names, and possessives like `John's` $\rightarrow$ `Krishna's`) before displaying it to the user.

### 🖥️ 6. Streamlined Streamlit Dashboard (`app.py`)
- Clean **2-tab interface** compatible with both **Dark Mode** and **Light Mode**:
  - **Tab 1 (`🔍 Document Inspector, Redactor & Compliance`)**: Upload `.txt` or paste text, view scrollable color-highlighted spans, redact selectively, and inspect/download compliance reports.
  - **Tab 2 (`💬 Secure Gemini Gateway Chat`)**: Transparent 4-stage pipeline viewer (*Original Prompt* $\rightarrow$ *Sanitized Dummy Prompt* $\rightarrow$ *Raw LLM Response* $\rightarrow$ *Rehydrated Final Output*) + live vault mapping table.

---

## 2. Architecture Overview

```mermaid
flowchart TB
    subgraph UI["Streamlit Presentation Layer (app.py)"]
        Tab1["Tab 1: Inspector, Redactor and Compliance"]
        Tab2["Tab 2: Secure Reversible Gateway Chat"]
    end

    subgraph Core["Avaran Privacy Middleware Core (privacy_core)"]
        Ingest["ingestion.py: Normalizer and SHA-256 Hash"]
        Detector["detector: Presidio NLP and Checksum Rules"]
        Scorer["risk_scorer.py: Risk Formula 0-100"]
        Redactor["redactor.py: Black-box, Tagged and Partial Masking"]
        Reporter["reporter.py: GDPR, HIPAA and PCI-DSS Audits"]

        subgraph Sanitization["Zero-Exposure LLM Gateway"]
            LocalAI["Local AI: LiteRT-LM Gemma and Faker Fallback"]
            Vault["Ephemeral Vault: In-Memory TTL Cache"]
            Sanitizer["sanitizer.py: Back-to-Front Replacement"]
            Rehydrator["rehydrator.py: Boundary and Name Rehydration"]
        end
    end

    subgraph LLM["LLM Execution Layer"]
        Gemini["Primary: Google Gemini API"]
        LocalGemma["Fallback: On-Device LiteRT-LM Gemma"]
    end

    Tab1 --> Ingest --> Detector --> Scorer
    Scorer --> Redactor
    Scorer --> Reporter
    Tab2 --> Sanitizer
    Sanitizer <--> Vault
    Sanitizer --> LocalAI
    Sanitizer -->|"Sanitized Prompt (Dummy Data)"| Gemini
    Gemini -.->|"On Error or Unavailable"| LocalGemma
    Gemini -->|"Response with Dummy Data"| Rehydrator
    LocalGemma -->|"Response with Dummy Data"| Rehydrator
    Rehydrator <--> Vault
    Rehydrator -->|"Final Response (Real Data Restored)"| Tab2
```

---

## 3. Quick Start Guide

### Step 1: Create & Activate Virtual Environment
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### Step 2: Install Dependencies
```powershell
pip install -r requirements.txt
```

### Step 3: Download Spacy Language Model
```powershell
python -m spacy download en_core_web_sm
```

### Step 4: (Optional) Add Local LiteRT-LM Gemma Model
Place a `.litertlm` Gemma model (for example `gemma-4-E2B-it.litertlm` from `litert-community` on Hugging Face) inside the `models/` folder. Avaran automatically discovers `.litertlm` files in `models/` and runs them on CPU/GPU via `litert-lm-api`.

### Step 5: Configure Environment Variables
Copy `.env.example` to `.env`:
```powershell
Copy-Item .env.example .env
```
Update `.env` with your Google Gemini API key:
```env
GEMINI_API_KEY=your_actual_gemini_api_key_here
GEMINI_MODEL_ID=gemini-2.5-flash
```
*(Use `GEMINI_API_KEY=mock` for offline testing without a key, or leave it blank to use your local `.litertlm` Gemma model directly).*

### Step 6: Launch Avaran
```powershell
streamlit run app.py
```

---

## 4. Running the Test Suite

Run all unit, round-trip, and end-to-end tests:
```powershell
pytest tests/ -v
```

---

## 5. Configuration Options (`.env`)

| Variable | Description | Default |
| :--- | :--- | :--- |
| `GEMINI_API_KEY` | Google Gemini API Key (`mock` for offline test mode) | *None* |
| `GEMINI_MODEL_ID` | Target Gemini model name | `gemini-2.5-flash` |
| `LITERT_GEMMA_MODEL_PATH` | Optional explicit path to local `.litertlm` model (auto-discovers `models/` if unset) | *Auto-discovered* |
| `SESSION_VAULT_TTL_SECONDS` | In-memory session vault time-to-live in seconds | `900` (15 minutes) |

---

## 6. Security Guarantees
- **Zero Disk Persistence of Raw PII**: Sensitive tokens and original values are never written to disk or application logs.
- **Zero Cloud Exposure**: Real personal or financial data is stripped and replaced with synthetic surrogates *before* any prompt leaves your machine.
- **Ephemeral Auto-Purge**: Session mappings automatically expire and are purged from memory after the configured TTL.
