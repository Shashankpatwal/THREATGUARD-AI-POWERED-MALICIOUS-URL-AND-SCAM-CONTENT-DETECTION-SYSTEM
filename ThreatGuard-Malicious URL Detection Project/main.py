from flask import Flask, render_template, request
from google import genai
from dotenv import load_dotenv
import os
import PyPDF2

# ----------------------------
# Load Environment Variables
# ----------------------------
load_dotenv()

# ----------------------------
# Flask App
# ----------------------------
app = Flask(__name__)

# ----------------------------
# Gemini Client
# ----------------------------
api_key = os.getenv("GOOGLE_API_KEY")

if not api_key:
    raise ValueError("GOOGLE_API_KEY not found in .env file")

client = genai.Client(api_key=api_key)


# ----------------------------
# Scam Detection Function
# ----------------------------
def predict_fake_or_real_email_content(text):

    prompt = f"""
You are an expert in cyber security.

Analyze the following text and determine whether it is:

1. Legitimate
2. Scam/Fake

Explain the reason in simple language.

Text:

{text}

Return only the result.
"""

    try:

        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt
        )

        return response.text

    except Exception as e:
        return f"Error: {str(e)}"


# ----------------------------
# URL Detection Function
# ----------------------------
def url_detection(url):

    prompt = f"""
You are a cyber security expert.

Analyze this URL:

{url}

Classify it into ONLY ONE category:

benign
phishing
malware
defacement

Return ONLY the category name in lowercase.
"""

    try:

        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt
        )

        return response.text.strip().lower()

    except Exception as e:
        return f"Error: {str(e)}"


# ----------------------------
# Home Page
# ----------------------------
@app.route('/')
def home():
    return render_template("index.html")


# ----------------------------
# File Scanner
# ----------------------------
@app.route('/scam/', methods=['POST'])
def detect_scam():

    if 'file' not in request.files:
        return render_template(
            "index.html",
            message="No file uploaded."
        )

    file = request.files['file']

    extracted_text = ""

    if file.filename.endswith(".pdf"):

        pdf_reader = PyPDF2.PdfReader(file)

        for page in pdf_reader.pages:

            text = page.extract_text()

            if text:
                extracted_text += text + "\n"

    elif file.filename.endswith(".txt"):

        extracted_text = file.read().decode("utf-8")

    else:

        return render_template(
            "index.html",
            message="Please upload only PDF or TXT files."
        )

    if extracted_text.strip() == "":

        return render_template(
            "index.html",
            message="No readable text found."
        )

    result = predict_fake_or_real_email_content(extracted_text)

    return render_template(
        "index.html",
        message=result
    )


# ----------------------------
# URL Scanner
# ----------------------------
@app.route('/predict', methods=['POST'])
def predict_url():

    url = request.form.get("url")

    if not url:

        return render_template(
            "index.html",
            message="Please enter a URL."
        )

    if not url.startswith(("http://", "https://")):

        return render_template(
            "index.html",
            message="URL must start with http:// or https://"
        )

    prediction = url_detection(url)

    return render_template(
        "index.html",
        input_url=url,
        predicted_class=prediction
    )


# ----------------------------
# Run Flask
# ----------------------------
if __name__ == "__main__":
    app.run(debug=True)