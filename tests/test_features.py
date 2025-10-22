"""
Unit tests for feature extraction
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.utils.feature_extractor import URLFeatureExtractor


def test_benign_url():
    """Test feature extraction on benign URL"""
    extractor = URLFeatureExtractor()
    
    url = "https://www.google.com/search"
    features = extractor.extract_all_features(url)
    
    assert features is not None
    assert features['is_https'] == 1
    assert features['has_ip_address'] == 0
    assert features['has_suspicious_word'] == 0
    print("✅ Benign URL test passed")


def test_malicious_url():
    """Test feature extraction on malicious URL"""
    extractor = URLFeatureExtractor()

    url = "http://pay-pal.com/verify-account"
    features = extractor.extract_all_features(url)

    assert features is not None
    assert features['is_https'] == 0  # No HTTPS
    assert features['has_suspicious_word'] == 1  # Contains 'verify'
    assert features['domain_has_hyphen'] == 1
    print("✅ Malicious URL test passed")


def test_ip_based_url():
    """Test IP address detection"""
    extractor = URLFeatureExtractor()
    
    url = "http://192.168.1.1/login"
    features = extractor.extract_all_features(url)
    
    assert features['has_ip_address'] == 1
    print("✅ IP-based URL test passed")


def test_entropy_calculation():
    """Test entropy calculation"""
    extractor = URLFeatureExtractor()
    
    # Random string should have high entropy
    random_url = "http://asd98f7asdf987asdf.com"
    features1 = extractor.extract_all_features(random_url)
    
    # Regular string should have lower entropy
    normal_url = "http://google.com"
    features2 = extractor.extract_all_features(normal_url)
    
    assert features1['domain_entropy'] > features2['domain_entropy']
    print("✅ Entropy calculation test passed")


if __name__ == "__main__":
    print("Running unit tests...\n")
    test_benign_url()
    test_malicious_url()
    test_ip_based_url()
    test_entropy_calculation()
    print("\n✅ All tests passed!")