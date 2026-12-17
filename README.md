# AI-Based Phishing and Social Engineering Analyzer
An AI-powered web application designed to analyze suspicious URLs and email messages to identify potential phishing threats and social engineering indicators.

## Project Overview
The system uses Machine Learning and Natural Language Processing (NLP) techniques to analyze URLs and email content. It classifies suspicious inputs, identifies potential risk indicators, and provides security recommendations.

## Key Features
- URL Analysis:** Detects suspicious URLs using machine learning.
- Email Analysis:** Analyzes email text to identify potential phishing attempts.
- Risk Classification:** Displays Low Risk or High Risk results.
- Threat Indicators:** Highlights suspicious patterns.
- Security Recommendations:** Provides safety suggestions.
- Dashboard:** Displays analysis statistics.
- Analysis History:** Stores, views, and manages previous results.
- Responsive Interface:** Supports desktop and mobile screens.

## Technologies Used
- Python
- Flask
- HTML
- CSS
- JavaScript
- SQLite
- Scikit-learn
- Pandas
- NumPy
- TF-IDF
- Logistic Regression
- Random Forest

## Machine Learning Models
**URL Detection**
- Logistic Regression
- Decision Tree
- Random Forest

**Email Detection**
- TF-IDF Vectorization
- Logistic Regression

## Project Structure
```text
Phishing-Detection-System/
├── app.py
├── database.py
├── train_url_model.py
├── train_email_model.py
├── check_dataset.py
├── check_email_dataset.py
├── Datasets/
├── Models/
└── frontend/
    ├── routes/
    ├── templates/
    └── static/
```

## Installation and Setup
1. Clone the repository:
```bash
git clone https://github.com/Azizullah58/AI-Based-Phishing-and-Social-Engineering-Analyzer.git
```

2. Open the project folder:
```bash
cd AI-Based-Phishing-and-Social-Engineering-Analyzer
```

3. Create a virtual environment:
```bash
python -m venv venv
```

4. Activate the virtual environment on Windows:
```bash
venv\Scripts\activate
```

5. Install the required dependencies:
```bash
pip install -r requirements.txt
```

6. Run the application:
```bash
python app.py
```

7. Open your browser:
```text
http://127.0.0.1:5000
```

## Project Team
- Afnan Ahmad** — SE120232003
- Aziz Ullah** — SE120232011

## Supervisor
Prof. Dr. Hamad Hassan

## University
Kohat University of Science and Technology (KUST)

## Project Status
Currently under development as a Final Year Project (FYP).

## Disclaimer
This system is an academic project and is intended for educational and research purposes. Its predictions are not a guarantee that a URL or email is safe or malicious.
