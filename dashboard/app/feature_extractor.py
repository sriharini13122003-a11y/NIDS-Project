import pandas as pd

def extract_features(packet_info, encoders=None):
    """Create a feature DataFrame from a packet_info dict.

    packet_info should contain at least: 'protocol' and 'length'.
    encoders: optional dict of sklearn-like encoders used to transform categorical values.
    Returns a single-row pandas DataFrame matching the model's expected features.
    """
    protocol = packet_info.get('protocol', 'OTHER')
    length = packet_info.get('length', 0)

    # Encode protocol if encoder available
    try:
        protocol_encoded = encoders['protocol'].transform([protocol])[0] if encoders else 0
    except Exception:
        protocol_encoded = 0

    # Default/safe values for features the model expects
    service_encoded = 0
    flag_encoded = 0
    src_bytes = packet_info.get('src_bytes', length)
    dst_bytes = packet_info.get('dst_bytes', 0)
    count = packet_info.get('count', 1)
    srv_count = packet_info.get('srv_count', 1)

    features = pd.DataFrame([{
        'protocol_type': protocol_encoded,
        'service': service_encoded,
        'flag': flag_encoded,
        'src_bytes': src_bytes,
        'dst_bytes': dst_bytes,
        'count': count,
        'srv_count': srv_count
    }])

    return features
