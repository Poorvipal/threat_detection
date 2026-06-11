from flask import Flask, render_template, request
import re
import json
import os

app = Flask(__name__)

# XSS patterns
xss_patterns = [
    r"<script.*?>.*?</script>",
    r"javascript:",
    r"onerror=",
    r"onload=",
    r"alert\("
]

# SQL Injection patterns
sql_patterns = [
    r"union\s+select",
    r"drop\s+table",
    r"or\s+1=1",
    r"--",
    r"'"
]


def detect_attack(text):

    text = text.lower()

    for pattern in xss_patterns:
        if re.search(pattern, text):
            return "XSS Attack"

    for pattern in sql_patterns:
        if re.search(pattern, text):
            return "SQL Injection"

    return "Safe Input"


@app.route("/", methods=["GET", "POST"])
def home():

    result = ""

    if request.method == "POST":

        payload = request.form["payload"]

        result = detect_attack(payload)

        record = {
            "payload": payload,
            "result": result
        }

        with open("logs.json", "a") as file:
            file.write(json.dumps(record) + "\n")

    return render_template(
        "index.html",
        result=result
    )


@app.route("/history")
def history():

    records = []

    if os.path.exists("logs.json"):

        with open("logs.json", "r") as file:

            for line in file:

                records.append(json.loads(line))

    records.reverse()

    return render_template(
        "history.html",
        records=records
    )


if __name__ == "__main__":
    app.run(debug=True)