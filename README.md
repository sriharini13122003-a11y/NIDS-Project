# 📡 Realtime Cyberattack Detection Using AI – NIDS
### *MSc Final Year Project - High-Precision Real-Time Cybersecurity Monitoring*

RealTimeNIDS is a full-stack security application designed to detect and visualize network intrusions with extreme precision. Built using a modern **Cyber-Aesthetic** interface, it integrates a high-performance **Random Forest AI model** with **Live Packet Sniffing (Scapy)** and **Forensic Intelligence**.

---

## 🚀 Key Features

### 🎯 99.95% AI Detection Accuracy
*   Powered by an optimized **Random Forest Ensemble** model.
*   Classifies traffic into **DoS**, **Probe**, **U2R**, **R2L**, and **Normal**.
*   Real-time system health monitoring and precision tracking.

### 🔒 Secure Terminal Gateway
*   **Modern Glass Interface**: High-performance glassmorphism design with a clean, professional aesthetic.
*   **Authentication Hub**: Restricted access for security operators only.
*   **Session Management**: Secure login/logout flow with Django authentication.
*   **Protected APIs**: All data endpoints require authorized sessions.

### 📄 Digital Forensics & Reporting
*   **PDF Forensic Export**: Generate professional, branded security audit reports with one click.
*   **CSV Intelligence**: Export raw incident logs for external analysis.
*   **Incident Inspector**: Deep-dive analysis board for individual packet features.

### 🌍 Global & Local Threat Attribution
*   **Real-World Geolocation**: Resolves attacker IPs to actual coordinates (Lat/Long) and countries.
*   **Global Threat Map**: Visualizes the origin of incoming threats in real-time.
*   **Localized India Intelligence**: Dedicated view to track and visualize cyber threats targeting or originating from Indian cities.

### 🧠 Attack Knowledge Base
*   **Integrated Education**: Inspector modal provides detailed definitions, causes, and execution methods for every attack type.
*   **Visual Forensics**: AI-generated high-tech visualizations for each attack category.
*   **Full-Page Attack Dossiers**: A dedicated encyclopedia interface for deep-dive learning about specific threats (DoS, Probe, U2R, R2L).

---

## 🏗️ Getting Started

### Prerequisites
*   **Python 3.8+**
*   **Npcap** (Required for Live Mode on Windows): [Download Npcap](https://npcap.com/)
*   **Virtual Environment** (`venv`)

### Installation & Setup

1.  **Clone and Prep Environment**:
    ```powershell
    python -m venv venv
    .\venv\Scripts\activate
    pip install -r requirements.txt
    ```

2.  **Initialize Database & Operator**:
    ```powershell
    python dashboard\manage.py migrate
    # Create the default operator
    python dashboard\manage.py shell -c "from django.contrib.auth.models import User; User.objects.create_superuser('admin', 'admin@example.com', 'password123')"
    ```

3.  **Start the Command Center**:
    ```powershell
    # Terminal 1: Web Dashboard
    python dashboard\manage.py runserver 127.0.0.1:8000
    
    # Terminal 2: AI Sniffer
    python dashboard\manage.py sniff_packets
    ```

---

## 🔑 Access Credentials
*   **Login URL**: [http://127.0.0.1:8000/](http://127.0.0.1:8000/)
*   **Username**: `admin`
*   **Password**: `password123`

---

## 🛠️ Architecture
The system follows a three-layer architecture:
1.  **Ingestion Layer**: Scapy sniffs packets or generates synthetic traffic (Demo Mode).
2.  **Intelligence Layer**: A pre-trained ML model (`models/rf_model.pkl`) classifies traffic features in real-time.
3.  **Visualization Layer**: A Django/Modern-JS frontend displays live logs, threat maps, and analytics.

---

## 📑 MSc Submission Notes
*   **System Health**: Accuracy is calculated dynamically from the trained model's performance on validation data.
*   **Demo Mode**: If Npcap is missing, the system will automatically run in high-fidelity Demo Mode to ensure a robust presentation experience.
*   **Forensics**: The PDF export is designed for inclusion in the final thesis documentation.
