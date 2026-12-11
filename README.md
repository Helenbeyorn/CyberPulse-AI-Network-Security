# AI-Powered Network Security Intelligence Platform

An intelligent network traffic analysis platform that combines Machine Learning, Explainable AI and Generative AI to identify suspicious network activity and generate understandable security assessments.

## Overview

The platform analyses network traffic using supervised and unsupervised machine learning techniques.

It combines:
- Random Forest for binary network traffic classification.
- Isolation Forest for anomaly detection.
- SHAP for model explainability.
- Llama 3.2 through Ollama for natural-language security explanations.
- Streamlit for interactive visualisation.
- SQLite for persistent alert storage.

The system processes CIC-IDS2017-compatible network-flow CSV files and generates threat assessments and downloadable security reports.

## Key Features

### 1. Network Traffic Classification
- Random Forest-based binary classification.
- Identifies traffic as BENIGN or ATTACK.
- Calculates attack probabilities.

### 2. Anomaly Detection
- Isolation Forest identifies unusual network traffic.
- Detects potential anomalies independently of the supervised classifier.

### 3. Hybrid Threat Assessment

Combines predictions from both models into four categories:

| Category | Meaning |
|---|---|
| NORMAL | Neither model flags the traffic |
| ML_ATTACK | Random Forest flags an attack |
| POTENTIAL_UNKNOWN_THREAT | Isolation Forest flags an anomaly |
| BOTH_MODELS_FLAGGED | Both models flag the traffic |

These categories represent model assessments, not confirmed attacks.

### 4. Explainable AI
- SHAP identifies influential features.
- Displays feature contributions for individual predictions.
- Helps users understand model behaviour.

### 5. Generative AI Security Explanations
- Uses Llama 3.2 through Ollama.
- Generates natural-language explanations from model evidence.
- Helps make technical detection results easier to understand.

### 6. Security Dashboard
- Interactive Streamlit interface.
- Traffic analysis summaries.
- Threat detection charts.
- Individual record investigation.
- Downloadable security assessment reports.

### 7. Alert Management
- SQLite-based alert storage.
- Saves investigated records and AI explanations.
- Displays historical alerts.
- Supports alert history downloads.

## System Architecture

The application follows this workflow:

1. CSV upload.
2. Data preprocessing and feature validation.
3. Random Forest classification.
4. Isolation Forest anomaly detection.
5. Hybrid threat assessment.
6. SHAP-based explanation.
7. GenAI security explanation.
8. Alert storage and report generation.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core development |
| Pandas | Data manipulation |
| NumPy | Numerical operations |
| Scikit-learn | Machine Learning |
| Random Forest | Supervised classification |
| Isolation Forest | Anomaly detection |
| SHAP | Explainable AI |
| Ollama | Local LLM execution |
| Llama 3.2 | Generative AI explanations |
| Streamlit | Dashboard |
| SQLite | Alert database |
| Matplotlib | Data visualisation |
| Jupyter Notebook | Experimentation |

## Dataset

**CIC-IDS2017**

The project uses the CIC-IDS2017 network intrusion detection dataset.

The dataset contains benign network traffic and multiple attack categories, including:

- DoS
- DDoS
- PortScan
- Bot
- FTP-Patator
- SSH-Patator
- Web Attacks
- Infiltration

The current Random Forest implementation performs binary classification rather than predicting individual attack categories.

## Machine Learning Experiments

Three Random Forest configurations were explored.

| Model | Training approach |
|---|---|
| Model 1 | Random train-test split |
| Model 2 | Monday–Thursday training, 200,000 records |
| Model 3 | Monday–Thursday training, 250,000 records |

### Generalisation Evaluation

Friday traffic was used to evaluate Models 2 and 3.

Key observations:

- Models 2 and 3 failed to detect Friday Bot attacks.
- Model 3 did not meaningfully improve upon Model 2.
- Both models achieved approximately 63.5% recall on Friday DDoS traffic.
- Increasing the training sample alone did not solve the generalisation problem.

Model 1 achieved higher scores on the recorded Friday evaluations, but its random split does not constitute an independent generalisation test.

These experiments demonstrate the importance of evaluating intrusion detection models beyond overall accuracy.

## Project Structure

```text
AI-Network-Security/
│
├── dashboard/
│   ├── app.py
│   └── pages/
│
├── data/
│   ├── raw/
│   ├── processed/
│   └── external/
│
├── database/
│   └── alert_database.py
│
├── genai/
│   └── llm_explainer.py
│
├── ml_engine/
│   └── pipeline.py
│
├── models/
│   ├── random_forest.pkl
│   ├── isolation_forest.pkl
│   └── random_forest_model3.pkl
│
├── notebooks/
│   ├── 01_data_exploration.ipynb
│   ├── 02_data_preprocessing.ipynb
│   ├── 03_model_training.ipynb
│   ├── 04_anomaly_detection.ipynb
│   ├── 05_genai_explanation.ipynb
│   ├── 06_model3_training.ipynb
│   └── 07_final_model_comparison.ipynb
│
├── preprocessing/
│   ├── feature_columns.json
│   ├── imputation_values.json
│   └── preprocess.py
│
├── reports/
│
├── requirements.txt
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd AI-Network-Security
```

### 2. Create a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Install and configure Ollama

Install Ollama and download the model:

```bash
ollama pull llama3.2:1b
```

Ensure Ollama is running before using GenAI explanations.

### 5. Prepare the dataset and model files

Place the CIC-IDS2017 CSV files in:

```text
data/raw/
```

Ensure the required trained model files and preprocessing configuration files are available in their respective directories.

### 6. Launch the dashboard

From the project root:

```bash
streamlit run dashboard/app.py
```

The Streamlit application will open in your browser.

## Limitations

- The current Random Forest performs binary classification.
- The system expects CIC-IDS2017-compatible network-flow CSV features.
- It does not directly process raw PCAP files.
- Model performance can vary across different network traffic captures.
- Isolation Forest may produce false positives and miss actual attacks.
- GenAI explanations are generated from model evidence and should not be treated as independent security verification.
- Model predictions do not confirm that an attack has occurred.
- The current application performs CSV-based analysis rather than continuous real-time network monitoring.

## Future Improvements

- Improve generalisation across different network traffic captures.
- Evaluate additional unseen attack scenarios.
- Improve anomaly detection performance.
- Enhance model calibration and threshold selection.
- Add more detailed security reporting.
- Explore real-time network traffic integration.

## Disclaimer

This project is developed for educational and research purposes. Its predictions are intended to assist network traffic analysis and should not replace professional security investigation.

## Author

Developed as a Machine Learning and Generative AI project focused on network security intelligence.