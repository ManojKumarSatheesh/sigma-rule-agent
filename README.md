# Sigma Rule Agent

A local AI-powered cybersecurity assistant that converts a short threat description or a MITRE ATT&CK technique ID into a Sigma detection rule using a locally hosted LLM through Ollama.

## Overview

Security teams often need to write detection rules quickly, but creating Sigma rules manually takes time and requires detection engineering knowledge. This project provides a lightweight local prototype that accepts natural-language threat descriptions or ATT&CK technique identifiers and generates Sigma YAML through a Streamlit interface backed by Ollama.

The current prototype focuses on:
- Local LLM-based Sigma rule generation.
- Basic output cleaning and YAML extraction.
- Simple rule validation.
- Bounded self-correction for obvious output drift.
- A downloadable Sigma rule from the UI.

## Problem

Detection engineering is important for SOC teams because rule quality directly affects what malicious behavior can be detected in logs. Writing Sigma manually can be slow, and maintaining coverage across a growing ATT&CK knowledge base is an ongoing burden for security teams.

This project addresses a practical problem:
- Analysts may know the attacker behavior they want to detect, but not how to write a Sigma rule from scratch.
- Small teams may not have dedicated detection engineering capacity.
- Some environments require local tooling and cannot send sensitive detection logic to external cloud APIs.

## Solution

This application lets a user enter either:
- A short threat description such as `Suspicious PowerShell execution`, or
- A MITRE ATT&CK technique ID such as `T1059.001`.

The app then:
1. Sends a prompt to a local Ollama model.
2. Cleans the returned response.
3. Extracts YAML if the model wraps the answer in Markdown fences.
4. Checks whether the output is obviously misaligned with the input.
5. Retries once with a correction prompt if needed.
6. Falls back to a predefined rule when generation fails or drifts too far.
7. Displays the generated Sigma rule and allows it to be downloaded.

## Why local?

This prototype uses a local LLM served by Ollama, which means the generation step can run without sending data to an external API. That is useful for cybersecurity workflows where threat descriptions, detections, and internal logic may be sensitive.

## Features

- Streamlit web interface.
- Local Ollama integration.
- Support for natural-language input.
- Support for ATT&CK technique ID input.
- YAML block extraction from model output.
- Basic validation of required Sigma sections.
- One-step self-correction for obvious technique drift.
- Download button for the generated Sigma rule.

## Architecture

The prototype follows a simple local pipeline:

```text

User Input

 ↓

Streamlit UI

 ↓

Prompt Builder

 ↓

Ollama Local Model (llama3.1:8b)

 ↓

Output Cleaning / YAML Extraction

 ↓

Basic Validation + Drift Check

 ↓

Optional Self-Correction Retry

 ↓

Fallback Rule (if needed)

 ↓

Display + Download Sigma YAML

```

## Tech stack

- Python
- Streamlit
- Ollama
- Llama 3.1 8B
- Requests
- Regular expressions for cleanup and extraction

## Project structure

```text

sigma-rule-agent/

├── app.py

├── outputs/

│   └── sample-rule.yaml

├── requirements.txt

└── README.md

```

## Setup instructions

### 1. Clone the repository

```bash

git clone <https://github.com/ManojKumarSatheesh/sigma-rule-agent.git>

cd sigma-rule-agent

```

### 2. Create and activate a virtual environment

Windows PowerShell:

```powershell

python -m venv venv

.\venv\Scripts\Activate.ps1

```

### 3. Install dependencies

```bash

pip install streamlit requests

```

Or, if you have a `requirements.txt`:

```bash

pip install -r requirements.txt

```

### 4. Install Ollama

Install Ollama from the official site for your operating system. On Windows, Ollama serves its API locally on `http://localhost:11434`.

### 5. Pull the model

```powershell

ollama pull llama3.1:8b

```

### 6. Confirm Ollama is running

```powershell

Invoke-WebRequest http://localhost:11434 -UseBasicParsing

```

Expected response:

```text

Ollama is running

```

You can also list available models:

```powershell

ollama list

```

Ollama also exposes a local API such as `/api/tags` and `/api/generate` on port 11434.

### 7. Run the Streamlit app

```powershell

python -m streamlit run app.py

```

Then open the local URL shown in the terminal.

## How to use

Enter one input at a time, for example:

- `Suspicious PowerShell execution`
- `Suspicious use of rundll32.exe`
- `T1059.001`
- `Unknown suspicious process`

The app will generate a Sigma rule, validate it, explain it, and let you download the YAML output.

## Example use cases

### Example 1: Natural-language input

Input:

```text

Suspicious PowerShell execution

```

Expected behavior:
- The app generates a PowerShell-related Sigma rule.
- The explanation describes suspicious PowerShell execution activity.

### Example 2: ATT&CK input

Input:

```text

T1059.001

```

Expected behavior:
- The app treats it as an ATT&CK technique identifier.
- The app attempts to keep the result aligned with PowerShell execution.
- If the first output drifts, the app retries once with a correction prompt.

## Validation approach

The current prototype performs lightweight validation by checking for required Sigma-style sections such as:

- `title`
- `id`
- `status`
- `logsource`
- `detection`
- `falsepositives`
- `level`

It also checks for:
- Missing `selection`
- Missing `condition`
- Markdown code fences in the final displayed output

This is useful for a prototype, but it is not the same as full schema validation with `sigma-cli`.

## Current limitations

This project is a working prototype, not a production-ready detection engineering platform.

Known limitations:
- Validation is still basic and may pass semantically weak or non-standard Sigma fields.
- The local model may still produce incorrect field names or awkward detection logic.
- ATT&CK alignment is better than before, but not guaranteed for all techniques.
- The current version does not yet use a RAG pipeline grounded in Sigma schema documentation.
- The current version does not yet convert rules automatically into Splunk SPL, Microsoft Sentinel KQL, or Elastic EQL.
- The current version does not yet use `sigma-cli` for full parser-level validation and correction.

## Relation to the larger research project

This repository is a practical prototype based on a broader dissertation idea: a local LLM-driven Sigma rule generation system with schema grounding, automated validation, bounded self-correction, and multi-backend conversion. The long-term research goal is to evaluate whether such a system can reduce the time and expertise needed to produce syntactically valid and operationally useful detection rules.

## Security note

Do not place API keys, passwords, or confidential internal data in the repository or prompts. The capstone guidance explicitly warns not to include secrets in submitted code.

## Suggested demo flow

For a short demo video, use this sequence:

- Show Ollama running locally.
- Show `ollama list` with `llama3.1:8b`.
- Launch the Streamlit app.
- Generate a rule for `Suspicious PowerShell execution`.
- Generate a rule for `Suspicious use of rundll32.exe`.
- Generate a rule for `T1059.001`.
- Download the YAML file.
- Briefly explain the local architecture and fallback/self-correction logic.

## Future improvements

Planned next steps:
- Integrate `sigma-cli` for stricter validation.
- Add schema-grounded retrieval using Sigma documentation.
- Add ATT&CK context retrieval.
- Add conversion to Splunk SPL, Microsoft Sentinel KQL, and Elastic EQL.
- Add logging for first-pass generation versus corrected generation.
- Evaluate accuracy and usability with practitioner feedback.

## License

For the Kaggle capstone, winning submissions may need to be open-sourced under CC-BY 4.0 according to the competition rules.

## Acknowledgments

This project was built as part of the Kaggle **AI Agents: Intensive Vibe Coding Capstone Project**, which requires a writeup, video, project link, and supporting documentation in a public repository.