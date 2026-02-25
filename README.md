# 🛡️ Cyber Threat Intelligence (CTI) Dashboard

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-2.3-black)](https://flask.palletsprojects.com)
[![MongoDB](https://img.shields.io/badge/MongoDB-6.0-green)](https://mongodb.com)
[![Bootstrap](https://img.shields.io/badge/Bootstrap-5-purple)](https://getbootstrap.com)
[![License](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

A **real‑time, professional‑grade dashboard** that aggregates, visualizes, and analyzes threat intelligence from open sources. Designed for Security Operations Centers (SOCs), threat hunters, and analysts to monitor Indicators of Compromise (IOCs), perform instant lookups, and export data for further investigation.

![Dashboard Preview](screenshots/dashboard.png)  
*Figure 1: Main dashboard view with summary cards, charts, map, and IOC table*

---

## ✨ Features

- **Live Threat Feed** – Automatically pulls IOCs from VirusTotal and AbuseIPDB every 5 minutes (configurable). Each IOC is enriched with a threat level (High/Medium/Low).
- **Interactive Dashboard**  
  - Summary cards: Total IOCs, High severity count, unique sources, last update time.  
  - Line chart: Threat trend over the last 7 days.  
  - Pie chart: Distribution of IOC types (IP, domain, etc.).  
  - Doughnut chart: Threat level breakdown.  
  - World map: Geolocation of IP addresses (powered by Leaflet + ip‑api.com).  
- **Threat Lookup** – Enter any IP or domain to get real‑time reputation from VirusTotal and AbuseIPDB.  
  - Combined risk score (0–100) with coloured progress bar.  
  - Popular threat categories (if available).  
  - Lookup history for the same target.  
  - **One‑click “Add to Feed”** – manually insert the IOC into the local database with custom tags.  
- **Tagging & Export** – Assign custom tags (e.g., “phishing”, “C2”) to any IOC. Export the entire feed to **CSV** for integration with SIEMs or spreadsheets.  
- **Background Scheduler** – APScheduler runs independently, ensuring the feed stays fresh without blocking the web interface.  
- **Dark Theme** – Built with Bootstrap 5, optimized for 24/7 SOC environments.

---

## 🧰 Technology Stack

| Component       | Technology                                                                 |
|-----------------|----------------------------------------------------------------------------|
| Backend         | Flask 2.3 (Python 3.9+), APScheduler 3.10, Requests 2.31                  |
| Database        | MongoDB 6.0 (PyMongo 4.5)                                                  |
| Frontend        | Bootstrap 5, jQuery 3.6, Chart.js 4, Leaflet 1.9                           |
| External APIs   | VirusTotal v3, AbuseIPDB v2, ip‑api.com (free geolocation)                 |
| Environment     | Windows 10/11, Visual Studio Code (but cross‑platform)                     |
| Other           | python‑dotenv, CSV export                                                   |

---

## 🏗️ Architecture

- **Frontend** communicates with Flask REST APIs via AJAX.  
- **Backend** handles requests, interacts with MongoDB, and calls external threat APIs.  
- **Background Updater** periodically fetches new IOCs and stores them in MongoDB.  
- All sensitive keys are stored in a `.env` file.

---

## 📸 Screenshots

| Dashboard Overview | Threat Lookup Page |
|--------------------|--------------------|
| ![Dashboard](screenshots/dashboard.png) | ![Lookup](screenshots/lookup.png) |

| Geolocation Map | 
|-----------------|
| ![Map](screenshots/map.png) 


---

## 🚀 Getting Started

### Prerequisites

- Python 3.9 or higher ([download](https://python.org))
- MongoDB Community Edition installed and running ([download](https://mongodb.com))
- API keys from [VirusTotal](https://www.virustotal.com/) (free tier) and [AbuseIPDB](https://www.abuseipdb.com/) (free tier)
- (Optional) Git for cloning

### Installation

1. **Clone the repository**  
   ```bash
   git clone https://github.com/yuvarajthestrange/cti-dashboard.git
   cd cti-dashboard
   ```

2. **Create a virtual environment** (Windows)  
   ```bash
   python -m venv venv
   .\venv\Scripts\activate
   ```

3. **Install dependencies**  
   ```bash
   pip install -r requirements.txt
   ```

4. **Set up environment variables**  
   Create a `.env` file in the root directory with the following content:
   ```ini
   MONGO_URI=mongodb://localhost:27017/
   MONGO_DB=cti_dashboard
   VIRUSTOTAL_API_KEY=your_virustotal_api_key
   ABUSEIPDB_API_KEY=your_abuseipdb_api_key
   SECRET_KEY=your_flask_secret_key
   SEED_SECRET=choose_a_strong_seed_key   # used for /seed route
   ```

5. **Ensure MongoDB is running**  
   If MongoDB is installed as a service, it should already be running. Otherwise start it manually:
   ```bash
   mongod
   ```

6. **Seed the database (optional)**  
   To populate the dashboard with sample IOCs for demonstration, visit:
   ```
   http://127.0.0.1:5000/seed?secret=your_seed_secret
   ```
   (Replace `your_seed_secret` with the value you set in `.env`.)

7. **Run the application**  
   ```bash
   python app.py
   ```

8. **Open your browser** and go to `http://127.0.0.1:5000`

---

## 📖 Usage Guide

### Dashboard
- **Summary Cards** give you an at‑a‑glance overview of the threat landscape.  
- **Charts** update automatically every 30 seconds.  
- **Map** shows the geographic distribution of IP addresses in the feed.  
- **IOC Table** lists the 50 most recent indicators. Click the **Tag** button to add a custom tag to any IOC.

### Threat Lookup
- Navigate to **Threat Lookup** from the top menu.  
- Enter an IP address or domain and click **Check**.  
- Review the **risk score**, detailed stats, and any categories.  
- If desired, add the IOC to your local feed using the **Add to Feed** form (optionally with tags).  
- Previous lookups for the same target are shown in a history table below.

### Export
- Click **Export CSV** in the navigation bar to download all IOCs as a CSV file.

---

## 🔌 API Endpoints (for reference)

| Endpoint              | Method | Description                                      |
|-----------------------|--------|--------------------------------------------------|
| `/api/iocs`           | GET    | Returns the 50 most recent IOCs (JSON)          |
| `/api/stats`          | GET    | Summary statistics (total, high, sources, last) |
| `/api/trend`          | GET    | Threat counts per day for the last 7 days       |
| `/api/types`          | GET    | Distribution of IOC types (IP, domain, etc.)    |
| `/api/threat-levels`  | GET    | Counts of High/Medium/Low IOCs                  |
| `/api/geoips`         | GET    | List of IP addresses (for map)                   |
| `/tag`                | POST   | Add a tag to an IOC                              |
| `/api/add_ioc`        | POST   | Manually insert an IOC (from lookup page)        |
| `/api/lookup_history/<target>` | GET | Previous lookups for a given target       |
| `/export/csv`         | GET    | Download all IOCs as a CSV file                  |
| `/seed`               | GET    | Seed the database (protected by secret)          |

---

## 🔮 Future Enhancements

- [ ] Integrate additional feeds (AlienVault OTX, MISP, URLhaus)
- [ ] User authentication (Flask‑Login) for multi‑user support
- [ ] Email/Slack alerts for new High‑severity IOCs
- [ ] STIX 2.1 export for interoperability
- [ ] Advanced filtering and search in the IOC table
- [ ] Caching of external API responses to respect rate limits

---

## 🤝 Contributing

Contributions are welcome! Feel free to open an issue or submit a pull request.

---

## 📄 License

This project is licensed under the MIT License – see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

- [VirusTotal](https://www.virustotal.com/) for their comprehensive threat intelligence API.
- [AbuseIPDB](https://www.abuseipdb.com/) for providing IP reputation data.
- [ip‑api.com](https://ip-api.com/) for free geolocation services.
- The Flask, MongoDB, Bootstrap, and Chart.js communities for excellent documentation and tools.

---

**Built with 🛡️ by [Yuvaraj]**
