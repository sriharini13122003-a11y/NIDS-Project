from flask import Flask, render_template
import joblib
import numpy as np
import os

app = Flask(__name__)

MODEL_PATH = os.path.join("..", "models", "rf_model.pkl")
model = joblib.load(MODEL_PATH)

@app.route("/")
def index():
    sample = np.array([[5, 100, 200, 1, 0, 1, 0]])
    prediction = model.predict(sample)[0]

    if prediction == 0:
        result = "✅ Normal Traffic"
    else:
        result = "🚨 Attack Detected"

    return render_template("index.html", result=result)

if __name__ == "__main__":
    app.run(debug=True)
