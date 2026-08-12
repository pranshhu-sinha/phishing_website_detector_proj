import pickle
from flask import Flask, render_template, request

from features import extract_features, FEATURE_NAMES

app = Flask(__name__)

# Load the trained model once when the app starts
with open("phishing_model.pkl", "rb") as f:
    model = pickle.load(f)


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    confidence = None
    url_input = ""

    if request.method == "POST":
        url_input = request.form.get("url", "").strip()
        if url_input:
            feats = extract_features(url_input)
            vector = [[feats[name] for name in FEATURE_NAMES]]

            prediction = model.predict(vector)[0]
            proba = model.predict_proba(vector)[0]

            result = "Phishing" if prediction == 1 else "Legitimate"
            confidence = round(max(proba) * 100, 2)

    return render_template("index.html", result=result, confidence=confidence, url_input=url_input)


if __name__ == "__main__":
    app.run(debug=True)