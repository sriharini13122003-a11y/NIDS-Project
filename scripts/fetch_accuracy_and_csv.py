import urllib.request
import json

ACCURACY_URL = 'http://127.0.0.1:8001/api/accuracy/?n=200'
CSV_URL = 'http://127.0.0.1:8001/api/download_csv/'
CSV_OUT = '..\\network_logs_sample.csv'

def fetch_accuracy():
    try:
        with urllib.request.urlopen(ACCURACY_URL, timeout=5) as r:
            body = r.read().decode('utf-8')
            data = json.loads(body)
            print('Accuracy response:', data)
            return data
    except Exception as e:
        print('Failed to fetch accuracy:', e)
        return None

def download_csv():
    try:
        urllib.request.urlretrieve(CSV_URL, CSV_OUT)
        print('Saved CSV to', CSV_OUT)
    except Exception as e:
        print('Failed to download CSV:', e)

if __name__ == '__main__':
    fetch_accuracy()
    download_csv()
