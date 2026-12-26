
# CyberShield Scanner

A Flask-based Website Vulnerability Scanner designed to identify potential security weaknesses in web applications.

## Overview

CyberShield Scanner is a cybersecurity project that helps identify common web application security issues through automated scanning. It provides scan results, severity levels, recommendations, and scan history.

## Features

- Security Headers Detection
- Potential SQL Injection Detection
- Reflected XSS Detection
- CSRF Form Validation Checks
- NoSQL Injection Detection
- Scan Results with Severity Levels
- MySQL Scan History
- Dashboard and Scan History Interface
- Localhost Target Validation

## Technologies Used

- Python
- Flask
- MySQL
- HTML
- CSS
- JavaScript
- Requests
- BeautifulSoup

## Project Structure

```text
CyberShield-Scanner/
├── scanner/
├── templates/
├── static/
├── sql_test_app/
├── NodeGoat/
├── app.py
├── database.py
├── requirements.txt
└── README.md
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/dhanshrianose24-ui/CyberShield-Scanner.git
```

### 2. Open the project folder

```bash
cd CyberShield-Scanner
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the environment (Windows)

```powershell
venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Configure the database

Create a MySQL database named:

```sql
CREATE DATABASE vulnerability_scanner;
```

Configure your local `.env` file with your database credentials. Never upload your `.env` file.

### 7. Run the application

```bash
python app.py
```

Open your browser:

```text
http://127.0.0.1:5000
```

## Security Notice

- This scanner is currently configured for authorized localhost testing.
- Findings indicate potential vulnerabilities and require manual verification.
- Use only on applications you own or have permission to test.

## Author

CyberShield Scanner - Web Application Security Project.
