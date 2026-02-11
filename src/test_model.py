import joblib
import numpy as np

# Load trained model
model = joblib.load("../models/rf_model.pkl")

# Example input (dummy network traffic)
sample = np.random.rand(1, 7)

# Prediction
prediction = model.predict(sample)

if prediction[0] == 1:
    print("⚠️ Attack Detected")
else:
    print("✅ Normal Traffic")
