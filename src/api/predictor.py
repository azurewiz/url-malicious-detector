"""
URL Malicious Detection Predictor Service
"""
import joblib
import numpy as np
import sys
import os

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.feature_extractor import URLFeatureExtractor


class URLPredictor:
    """Service for predicting URL maliciousness"""

    def __init__(self, model_path='src/models/url_detector_model.pkl',
                 scaler_path='src/models/scaler.pkl'):
        """Initialize predictor with trained model"""
        self.feature_extractor = URLFeatureExtractor()

        try:
            self.model = joblib.load(model_path)
            self.scaler = joblib.load(scaler_path)
            print("✅ Model and scaler loaded successfully")
        except Exception as e:
            print(f"❌ Error loading model: {e}")
            raise

    def predict(self, url: str):
        """
        Predict if URL is malicious

        Args:
            url: URL string to analyze

        Returns:
            dict with prediction results
        """
        try:
            # Extract features
            features = self.feature_extractor.extract_all_features(url)

            if features is None:
                return {
                    'error': 'Failed to extract features from URL',
                    'is_malicious': None,
                    'confidence': 0.0
                }

            # Convert to DataFrame for consistency
            import pandas as pd
            features_df = pd.DataFrame([features])

            # Ensure features are in the correct order as trained
            expected_features = [
                "url_length", "hostname_length", "path_length", "query_length",
                "num_dots", "num_hyphens", "num_underscores", "num_slashes",
                "num_questionmarks", "num_equal", "num_at", "num_ampersand",
                "num_exclamation", "num_space", "num_tilde", "num_comma",
                "num_plus", "num_asterisk", "num_hashtag", "num_dollar",
                "num_percent", "is_https", "is_http", "num_subdomains",
                "domain_length", "tld_length", "has_ip_address", "has_port",
                "has_suspicious_word", "url_entropy", "domain_entropy",
                "num_digits", "num_letters", "digit_ratio", "letter_ratio",
                "num_path_segments", "has_query_string", "num_query_params",
                "has_subdomain", "contains_numbers_domain", "is_suspicious_tld"
            ]

            # Reorder features to match training order
            features_df = features_df[expected_features]

            # Scale features
            features_scaled = self.scaler.transform(features_df)

            # Predict
            prediction = self.model.predict(features_scaled)[0]
            probability = self.model.predict_proba(features_scaled)[0]

            # Get confidence (probability of predicted class)
            confidence = probability[1] if prediction == 1 else probability[0]

            # Determine risk level
            risk_level = self._get_risk_level(probability[1])

            # Identify risk factors
            risk_factors = self._identify_risk_factors(url, features, probability[1])

            return {
                'is_malicious': bool(prediction),
                'confidence': float(confidence),
                'probability_malicious': float(probability[1]),
                'probability_benign': float(probability[0]),
                'risk_level': risk_level,
                'risk_factors': risk_factors
            }

        except Exception as e:
            print(f"Error in prediction: {e}")
            return {
                'error': str(e),
                'is_malicious': None,
                'confidence': 0.0
            }

    def _get_risk_level(self, malicious_prob):
        """Determine risk level based on probability"""
        if malicious_prob >= 0.9:
            return "CRITICAL"
        elif malicious_prob >= 0.7:
            return "HIGH"
        elif malicious_prob >= 0.4:
            return "MEDIUM"
        else:
            return "LOW"

    def _identify_risk_factors(self, url, features, malicious_prob):
        """Identify specific risk factors from URL"""
        risk_factors = []

        # Protocol check
        if features['is_https'] == 0:
            risk_factors.append("No HTTPS encryption")

        # Length checks
        if features['url_length'] > 100:
            risk_factors.append("Unusually long URL")

        # Suspicious patterns
        if features['has_ip_address'] == 1:
            risk_factors.append("IP address instead of domain name")

        if features['has_suspicious_word'] == 1:
            risk_factors.append("Contains suspicious keywords")

        if features['num_dots'] > 5:
            risk_factors.append("Excessive subdomains")

        if features['num_hyphens'] > 3:
            risk_factors.append("Excessive hyphens in domain")

        if features['is_suspicious_tld'] == 1:
            risk_factors.append("Suspicious top-level domain")

        if features['has_port'] == 1:
            risk_factors.append("Non-standard port specified")

        # Entropy check
        if features['url_entropy'] > 4.5:
            risk_factors.append("High randomness in URL structure")

        # Digit ratio
        if features['digit_ratio'] > 0.3:
            risk_factors.append("High proportion of digits")

        # If no specific factors but still malicious
        if not risk_factors and malicious_prob > 0.5:
            risk_factors.append("Suspicious URL pattern detected by ML model")

        return risk_factors if risk_factors else ["URL appears safe"]


# Global predictor instance
predictor = None

def get_predictor():
    """Get or create predictor instance"""
    global predictor
    if predictor is None:
        predictor = URLPredictor()
    return predictor
