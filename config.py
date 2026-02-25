import os
from dotenv import load_dotenv

load_dotenv()

MONGO_URI = os.getenv('MONGO_URI', 'mongodb://localhost:27017/')
MONGO_DB = os.getenv('MONGO_DB', 'cti_dashboard')
VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY')
ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY')
SECRET_KEY = os.getenv('SECRET_KEY', 'dev-secret-key')
SEED_SECRET = os.getenv('SEED_SECRET', 'seedsecret')

UPDATE_INTERVAL = 300  # seconds