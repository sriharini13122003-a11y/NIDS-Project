import time
import joblib
import os
import pandas as pd
import numpy as np
from django.core.management.base import BaseCommand
from scapy.all import sniff, IP, TCP, UDP, ICMP
from app.models import NetworkLog
from django.conf import settings
import json
import urllib.request
from app.feature_extractor import extract_features

try:
    import redis
except Exception:
    redis = None

class Command(BaseCommand):
    help = 'Sniff network packets and detect intrusions in real-time'

    def add_arguments(self, parser):
        parser.add_argument(
            '--demo',
            action='store_true',
            help='Start the sniffer in simulated mode (no Npcap/libpcap required)',
        )

    def handle(self, *args, **options):
        self.stdout.write(self.style.SUCCESS('Starting Packet Sniffer...'))
        force_demo = options.get('demo')
        
        # Load Model and Encoders
        model_path = os.path.join(settings.BASE_DIR, '../models/rf_model.pkl')
        encoders_path = os.path.join(settings.BASE_DIR, '../models/encoders.pkl')
        
        if not os.path.exists(model_path) or not os.path.exists(encoders_path):
            self.stdout.write(self.style.ERROR('Model or encoders not found. Please run train_model.py first.'))
            return

        self.stdout.write(self.style.NOTICE('Loading AI Neural Core...'))
        self.clf = joblib.load(model_path)
        self.encoders = joblib.load(encoders_path)
        
        # Explicit Demo Mode Request
        if force_demo:
            self.stdout.write(self.style.MIGRATE_LABEL("--- MANUAL OVERRIDE: STARTING SYSTEM IN DEMO MODE ---"))
            self.run_demo_mode()
            return

        # Try Sniffing, fallback to Demo Mode if it fails (e.g. no Npcap on Windows)
        try:
            from scapy.arch.windows import WindowsL3Socket
            from scapy.config import conf
            try:
                conf.L3socket = WindowsL3Socket
            except:
                pass 

            self.stdout.write(self.style.MIGRATE_HEADING("Interacting with LIVE NETWORK TRAFFIC..."))
            
            # Test if we can actually sniff (check for permission or missing drivers)
            # Scapy might just output warnings but not throw exception immediately
            sniff(prn=self.process_packet, store=False, filter="ip", count=1, timeout=2)
            
            # If we reached here without error, start full sniffer
            sniff(prn=self.process_packet, store=False, filter="ip")

        except Exception as e:
            self.stdout.write(self.style.WARNING(f"Live Sniffer Access Denied or Missing Drivers: {e}"))
            self.stdout.write(self.style.WARNING("TIP: Install Npcap (https://npcap.com/) for Live Mode on Windows."))
            self.stdout.write(self.style.MIGRATE_LABEL("--- AUTOMATIC FALLBACK: STARTING SYSTEM IN DEMO MODE ---"))
            self.run_demo_mode()

        # Setup redis publisher (best-effort)
        try:
            redis_host = getattr(settings, 'REDIS_HOST', 'localhost')
            redis_port = getattr(settings, 'REDIS_PORT', 6379)
            self.redis_client = redis.Redis(host=redis_host, port=redis_port, db=0) if redis else None
        except Exception:
            self.redis_client = None

    def get_geo_data(self, ip):
        """Fetch geolocation data for an IP address using ip-api.com."""
        try:
            # We skip local/private IPs as they won't resolve
            if ip.startswith(('192.168.', '10.', '127.', '172.16.')):
                return None
            
            with urllib.request.urlopen(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,lat,lon", timeout=3) as response:
                data = json.loads(response.read().decode())
                if data.get('status') == 'success':
                    return data
        except Exception:
            pass
        return None

    def run_demo_mode(self):
        import time
        import random
        
        while True:
            # Simulate a packet with the same logic as training for 99%+ accuracy alignment
            protocols = ['TCP', 'UDP', 'ICMP']
            services = ['http', 'private', 'domain_u', 'ftp_data']
            flags = ['SF', 'S0', 'REJ']
            
            # Public IP pool for realistic geolocation demonstration
            threat_ips = [
                '185.199.108.153', # USA
                '103.21.244.0',    # India
                '80.248.161.0',    # Germany
                '185.22.172.0',    # UK
                '203.0.113.0',      # Test range
                '117.200.0.0', # India
                '49.200.0.0'   # India
            ]
            
            # India Simulation Data (Lat, Lng, State, City)
            india_locations = [
                {'lat': 19.0760, 'lon': 72.8777, 'state': 'Maharashtra', 'city': 'Mumbai (Bandra)'},
                {'lat': 19.0760, 'lon': 72.8777, 'state': 'Maharashtra', 'city': 'Mumbai (Andheri)'},
                {'lat': 19.2183, 'lon': 72.9781, 'state': 'Maharashtra', 'city': 'Thane'},
                {'lat': 18.5204, 'lon': 73.8567, 'state': 'Maharashtra', 'city': 'Pune (Kothrud)'},
                {'lat': 18.5204, 'lon': 73.8567, 'state': 'Maharashtra', 'city': 'Pune (Hinjewadi)'},
                {'lat': 21.1458, 'lon': 79.0882, 'state': 'Maharashtra', 'city': 'Nagpur'},
                {'lat': 19.9975, 'lon': 73.7898, 'state': 'Maharashtra', 'city': 'Nashik'},
                {'lat': 28.7041, 'lon': 77.1025, 'state': 'Delhi', 'city': 'New Delhi (Connaught Place)'},
                {'lat': 28.5355, 'lon': 77.3910, 'state': 'Delhi', 'city': 'Noida (Sector 18)'},
                {'lat': 28.4595, 'lon': 77.0266, 'state': 'Haryana', 'city': 'Gurgaon (Cyber City)'},
                {'lat': 12.9716, 'lon': 77.5946, 'state': 'Karnataka', 'city': 'Bengaluru (Whitefield)'},
                {'lat': 12.9716, 'lon': 77.5946, 'state': 'Karnataka', 'city': 'Bengaluru (Indiranagar)'},
                {'lat': 12.2958, 'lon': 76.6394, 'state': 'Karnataka', 'city': 'Mysore'},
                {'lat': 12.9141, 'lon': 74.8560, 'state': 'Karnataka', 'city': 'Mangalore'},
                {'lat': 13.0827, 'lon': 80.2707, 'state': 'Tamil Nadu', 'city': 'Chennai (T. Nagar)'},
                {'lat': 13.0827, 'lon': 80.2707, 'state': 'Tamil Nadu', 'city': 'Chennai (Adyar)'},
                {'lat': 11.0168, 'lon': 76.9558, 'state': 'Tamil Nadu', 'city': 'Coimbatore'},
                {'lat': 9.9252, 'lon': 78.1198, 'state': 'Tamil Nadu', 'city': 'Madurai'},
                {'lat': 10.7905, 'lon': 78.7047, 'state': 'Tamil Nadu', 'city': 'Tiruchirappalli'},
                {'lat': 17.3850, 'lon': 78.4867, 'state': 'Telangana', 'city': 'Hyderabad (Gachibowli)'},
                {'lat': 17.3850, 'lon': 78.4867, 'state': 'Telangana', 'city': 'Hyderabad (Hitech City)'},
                {'lat': 17.9689, 'lon': 79.5941, 'state': 'Telangana', 'city': 'Warangal'},
                {'lat': 17.6868, 'lon': 83.2185, 'state': 'Andhra Pradesh', 'city': 'Visakhapatnam'},
                {'lat': 16.5062, 'lon': 80.6480, 'state': 'Andhra Pradesh', 'city': 'Vijayawada'},
                {'lat': 9.9312, 'lon': 76.2673, 'state': 'Kerala', 'city': 'Kochi'},
                {'lat': 8.5241, 'lon': 76.9366, 'state': 'Kerala', 'city': 'Thiruvananthapuram'},
                {'lat': 11.2588, 'lon': 75.7804, 'state': 'Kerala', 'city': 'Kozhikode'},
                {'lat': 22.5726, 'lon': 88.3639, 'state': 'West Bengal', 'city': 'Kolkata (Salt Lake)'},
                {'lat': 26.7271, 'lon': 88.3953, 'state': 'West Bengal', 'city': 'Siliguri'},
                {'lat': 20.2961, 'lon': 85.8245, 'state': 'Odisha', 'city': 'Bhubaneswar'},
                {'lat': 23.0225, 'lon': 72.5714, 'state': 'Gujarat', 'city': 'Ahmedabad (Navrangpura)'},
                {'lat': 21.1702, 'lon': 72.8311, 'state': 'Gujarat', 'city': 'Surat'},
                {'lat': 22.3072, 'lon': 73.1812, 'state': 'Gujarat', 'city': 'Vadodara'},
                {'lat': 26.9124, 'lon': 75.7873, 'state': 'Rajasthan', 'city': 'Jaipur (Malviya Nagar)'},
                {'lat': 24.5854, 'lon': 73.7125, 'state': 'Rajasthan', 'city': 'Udaipur'},
                {'lat': 26.2389, 'lon': 73.0243, 'state': 'Rajasthan', 'city': 'Jodhpur'},
                {'lat': 26.8467, 'lon': 80.9462, 'state': 'Uttar Pradesh', 'city': 'Lucknow'},
                {'lat': 26.4499, 'lon': 80.3319, 'state': 'Uttar Pradesh', 'city': 'Kanpur'},
                {'lat': 25.3176, 'lon': 82.9739, 'state': 'Uttar Pradesh', 'city': 'Varanasi'},
                {'lat': 27.1767, 'lon': 78.0081, 'state': 'Uttar Pradesh', 'city': 'Agra'},
                {'lat': 23.2599, 'lon': 77.4126, 'state': 'Madhya Pradesh', 'city': 'Bhopal'},
                {'lat': 22.7196, 'lon': 75.8577, 'state': 'Madhya Pradesh', 'city': 'Indore'},
                {'lat': 30.9010, 'lon': 75.8573, 'state': 'Punjab', 'city': 'Ludhiana'},
                {'lat': 31.6340, 'lon': 74.8723, 'state': 'Punjab', 'city': 'Amritsar'},
                {'lat': 30.7333, 'lon': 76.7794, 'state': 'Chandigarh', 'city': 'Chandigarh (Sector 17)'},
                {'lat': 25.5941, 'lon': 85.1376, 'state': 'Bihar', 'city': 'Patna'},
                {'lat': 26.1445, 'lon': 91.7362, 'state': 'Assam', 'city': 'Guwahati'}
            ]
            
            # Normal traffic uses private IPs; Attacks use public (threat) IPs
            protocol = random.choice(protocols)
            service = random.choice(services)
            flag = random.choice(flags)
            
            # Force attack simulation logic
            force_attack = random.random() < 0.25 # 25% chance of simulated threat
            
            if force_attack:
                src_ip = random.choice(threat_ips)
                # Ensure features trigger an attack prediction
                src_bytes = random.randint(5000, 10000)
                count = random.randint(80, 100)
            else:
                src_ip = f"192.168.1.{random.randint(1, 255)}"
                src_bytes = random.randint(0, 500)
                count = random.randint(1, 10)

            dst_ip = f"10.0.0.{random.randint(1, 255)}"
            dst_bytes = random.randint(0, 10000)
            srv_count = random.randint(1, 100)
            length = random.randint(60, 1500)
            
            # Predict using the loaded model
            # We must encode the categorical values first
            try:
                p_enc = self.encoders['protocol'].transform([protocol])[0]
                s_enc = self.encoders['service'].transform([service])[0]
                f_enc = self.encoders['flag'].transform([flag])[0]
            except:
                p_enc, s_enc, f_enc = 0, 0, 0

            features = pd.DataFrame([{
                'protocol_type': p_enc,
                'service': s_enc,
                'flag': f_enc,
                'src_bytes': src_bytes,
                'dst_bytes': dst_bytes,
                'count': count,
                'srv_count': srv_count
            }])
            
            prediction = self.clf.predict(features)[0]
            
            # Decision Engine (from user architecture diagram)
            decision = "ALLOWED" if prediction == 'normal' else "BLOCKED"
            
            # Fetch Geo Information for threats
            geo_data = None
            if decision == "BLOCKED":
                # Simulated India Data injection for demo visualization
                if random.random() < 0.6: # 60% chance to be from India in demo
                     loc = random.choice(india_locations)
                     geo_data = {
                         'lat': loc['lat'] + random.uniform(-0.05, 0.05), # Jitter
                         'lon': loc['lon'] + random.uniform(-0.05, 0.05),
                         'country': 'India',
                         'regionName': loc['state'],
                         'city': loc['city'],
                         'status': 'success'
                     }
                else:
                    geo_data = self.get_geo_data(src_ip)

            NetworkLog.objects.create(
                source_ip=src_ip,
                destination_ip=dst_ip,
                protocol=protocol,
                length=length,
                label=f"{prediction.upper()} ({decision})",
                src_bytes=src_bytes,
                dst_bytes=dst_bytes,
                count=count,
                srv_count=srv_count,
                latitude=geo_data.get('lat') if geo_data else None,
                longitude=geo_data.get('lon') if geo_data else None,
                country=geo_data.get('country') if geo_data else None,
                state=geo_data.get('regionName') if geo_data else None,
                city=geo_data.get('city') if geo_data else None
            )

            # Publish to Redis channel
            try:
                if getattr(self, 'redis_client', None):
                    payload = json.dumps({
                        'timestamp': time.strftime("%H:%M:%S"),
                        'src': src_ip,
                        'dst': dst_ip,
                        'protocol': protocol,
                        'label': f"{prediction.upper()} ({decision})",
                        'src_bytes': src_bytes,
                        'dst_bytes': dst_bytes,
                        'count': count,
                        'srv_count': srv_count,
                        'lat': geo_data.get('lat') if geo_data else None,
                        'lng': geo_data.get('lon') if geo_data else None,
                        'country': geo_data.get('country') if geo_data else None,
                        'state': geo_data.get('regionName') if geo_data else None,
                        'city': geo_data.get('city') if geo_data else None
                    })
                    self.redis_client.publish('nids:events', payload)
            except Exception:
                pass

            
            msg = f"[DEMO] [{protocol}] {src_ip} -> {dst_ip} | Pred: {prediction.upper()} | Decision: {decision}"
            if geo_data:
                msg += f" | Locale: {geo_data.get('country')}"

            if decision == 'BLOCKED':
                self.stdout.write(self.style.ERROR(msg))
            else:
                self.stdout.write(self.style.SUCCESS(msg))
                
            time.sleep(random.uniform(0.5, 1.5))


    def process_packet(self, packet):
        """Process a real captured packet."""
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            length = len(packet)
            
            # Identify Protocol
            protocol = 'OTHER'
            if TCP in packet:
                protocol = 'TCP'
            elif UDP in packet:
                protocol = 'UDP'
            elif ICMP in packet:
                protocol = 'ICMP'
            
            # Extract features using the shared pipeline
            # For live packets, we map simple attributes to the model's feature space
            packet_info = {
                'protocol': protocol,
                'length': length,
                'src_bytes': length, # Simplified mapping for live
                'dst_bytes': 0,
                'count': 1,
                'srv_count': 1
            }

            features = extract_features(packet_info, encoders=self.encoders)
            prediction = self.clf.predict(features)[0]
            
            # Decision Engine
            decision = "ALLOWED" if prediction == 'normal' else "BLOCKED"
            
            # Geolocation for non-local threats
            geo_data = None
            if decision == "BLOCKED":
                geo_data = self.get_geo_data(src_ip)

            # DB Persistance
            NetworkLog.objects.create(
                source_ip=src_ip,
                destination_ip=dst_ip,
                protocol=protocol,
                length=length,
                label=f"{prediction.upper()} ({decision})",
                src_bytes=length,
                dst_bytes=0,
                count=1,
                srv_count=1,
                latitude=geo_data.get('lat') if geo_data else None,
                longitude=geo_data.get('lon') if geo_data else None,
                country=geo_data.get('country') if geo_data else None,
                state=geo_data.get('regionName') if geo_data else None,
                city=geo_data.get('city') if geo_data else None
            )

            # Publish for Real-Time UI
            try:
                if getattr(self, 'redis_client', None):
                    payload = json.dumps({
                        'timestamp': time.strftime("%H:%M:%S"),
                        'src': src_ip,
                        'dst': dst_ip,
                        'protocol': protocol,
                        'label': f"{prediction.upper()} ({decision})",
                        'lat': geo_data.get('lat') if geo_data else None,
                        'lng': geo_data.get('lon') if geo_data else None,
                        'country': geo_data.get('country') if geo_data else None,
                        'state': geo_data.get('regionName') if geo_data else None,
                        'city': geo_data.get('city') if geo_data else None
                    })
                    self.redis_client.publish('nids:events', payload)
            except Exception:
                pass
            
            # Visual Output
            msg = f"[LIVE] [{protocol}] {src_ip} -> {dst_ip} | Pred: {prediction.upper()} | Decision: {decision}"
            if geo_data:
                msg += f" | Locale: {geo_data.get('country')}"

            if decision == 'BLOCKED':
                self.stdout.write(self.style.ERROR(msg))
            else:
                self.stdout.write(self.style.SUCCESS(msg))
