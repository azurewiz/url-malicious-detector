"""
Complete URL Feature Extraction
All 40+ features for malicious URL detection
"""
import pandas as pd
import numpy as np
from urllib.parse import urlparse, parse_qs
import tldextract

import re
from ipaddress import ip_address
import math


class URLFeatureExtractor:
    """Extract comprehensive features from URLs for ML model"""

    def __init__(self):
        self.suspicious_words = [
            'login', 'verify', 'account', 'update', 'confirm', 'secure',
            'banking', 'signin', 'ebay', 'paypal', 'amazon', 'suspend',
            'restricted', 'urgent', 'verify', 'click', 'free', 'bonus',
            'winner', 'congratulations', 'prize', 'gift', 'password'
        ]

        self.suspicious_tlds = [
            'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'loan',
            'work', 'click', 'download', 'racing', 'stream', 'bid',
            'win', 'accountant', 'science', 'party', 'gdn'
        ]

    def extract_all_features(self, url):
        """Extract all features from a URL (matching trained model features)"""
        try:
            # Ensure URL is string
            url = str(url).strip()

            # Parse URL
            parsed = urlparse(url)
            ext = tldextract.extract(url)

            features = {}

            # === LENGTH FEATURES ===
            features['url_length'] = len(url)
            features['hostname_length'] = len(parsed.netloc)
            features['path_length'] = len(parsed.path)
            features['query_length'] = len(parsed.query)

            # === STRUCTURE FEATURES ===
            features['num_dots'] = url.count('.')
            features['num_hyphens'] = url.count('-')
            features['num_underscores'] = url.count('_')
            features['num_slashes'] = url.count('/')
            features['num_questionmarks'] = url.count('?')
            features['num_equal'] = url.count('=')
            features['num_at'] = url.count('@')
            features['num_ampersand'] = url.count('&')
            features['num_exclamation'] = url.count('!')
            features['num_space'] = url.count(' ')
            features['num_tilde'] = url.count('~')
            features['num_comma'] = url.count(',')
            features['num_plus'] = url.count('+')
            features['num_asterisk'] = url.count('*')
            features['num_hashtag'] = url.count('#')
            features['num_dollar'] = url.count('$')
            features['num_percent'] = url.count('%')

            # === PROTOCOL FEATURES ===
            features['is_https'] = 1 if parsed.scheme == 'https' else 0
            features['is_http'] = 1 if parsed.scheme == 'http' else 0

            # === DOMAIN FEATURES ===
            features['num_subdomains'] = len(ext.subdomain.split('.')) if ext.subdomain else 0
            features['domain_length'] = len(ext.domain)
            features['tld_length'] = len(ext.suffix)

            # === SUSPICIOUS PATTERNS ===
            features['has_ip_address'] = self._has_ip(parsed.netloc)
            features['has_port'] = 1 if ':' in parsed.netloc and not self._has_ip(parsed.netloc) else 0
            features['has_suspicious_word'] = self._has_suspicious_word(url.lower())
            features['is_suspicious_tld'] = 1 if ext.suffix in self.suspicious_tlds else 0

            # === ENTROPY (RANDOMNESS) ===
            features['url_entropy'] = self._calculate_entropy(url)
            features['domain_entropy'] = self._calculate_entropy(ext.domain)

            # === CHARACTER FEATURES ===
            features['num_digits'] = sum(c.isdigit() for c in url)
            features['num_letters'] = sum(c.isalpha() for c in url)
            features['digit_ratio'] = features['num_digits'] / len(url) if len(url) > 0 else 0
            features['letter_ratio'] = features['num_letters'] / len(url) if len(url) > 0 else 0

            # === PATH FEATURES ===
            path_segments = [p for p in parsed.path.split('/') if p]
            features['num_path_segments'] = len(path_segments)
            features['has_query_string'] = 1 if parsed.query else 0
            features['num_query_params'] = len(parse_qs(parsed.query))

            # === DOMAIN CHARACTERISTICS ===
            features['has_subdomain'] = 1 if ext.subdomain else 0
            features['contains_numbers_domain'] = 1 if any(c.isdigit() for c in ext.domain) else 0

            return features

        except Exception as e:
            print(f"⚠️ Error extracting features from {url}: {e}")
            # Return default features
            return self._get_default_features()

    def _has_ip(self, hostname):
        """Check if hostname is an IP address"""
        try:
            # Remove port if present
            host = hostname.split(':')[0]
            ip_address(host)
            return 1
        except (ValueError, AttributeError):
            return 0

    def _has_suspicious_word(self, url_lower):
        """Check for suspicious words in URL"""
        return 1 if any(word in url_lower for word in self.suspicious_words) else 0

    def _calculate_entropy(self, text):
        """Calculate Shannon entropy of text"""
        if not text or len(text) == 0:
            return 0.0

        # Calculate probability of each character
        prob_dict = {}
        for char in text:
            prob_dict[char] = prob_dict.get(char, 0) + 1

        entropy = 0.0
        text_len = len(text)

        for count in prob_dict.values():
            prob = count / text_len
            if prob > 0:
                entropy -= prob * math.log2(prob)

        return entropy

    def _is_shortened_url(self, domain):
        """Check if domain is a URL shortener"""
        shorteners = [
            'bit.ly', 'goo.gl', 't.co', 'tinyurl.com', 'ow.ly',
            'is.gd', 'buff.ly', 'adf.ly', 'bit.do', 'short.link'
        ]
        return 1 if domain in shorteners else 0

    def _get_default_features(self):
        """Return default features when extraction fails"""
        return {
            'url_length': 0, 'hostname_length': 0, 'path_length': 0,
            'query_length': 0, 'num_dots': 0,
            'num_hyphens': 0, 'num_underscores': 0, 'num_slashes': 0,
            'num_questionmarks': 0, 'num_equal': 0, 'num_at': 0,
            'num_ampersand': 0, 'num_exclamation': 0, 'num_space': 0,
            'num_tilde': 0, 'num_comma': 0, 'num_plus': 0,
            'num_asterisk': 0, 'num_hashtag': 0, 'num_dollar': 0,
            'num_percent': 0, 'is_https': 0, 'is_http': 0,
            'num_subdomains': 0, 'domain_length': 0, 'tld_length': 0,
            'has_ip_address': 0, 'has_port': 0, 'has_suspicious_word': 0,
            'is_suspicious_tld': 0, 'url_entropy': 0, 'domain_entropy': 0,
            'num_digits': 0, 'num_letters': 0,
            'digit_ratio': 0, 'letter_ratio': 0, 'num_path_segments': 0,
            'has_query_string': 0, 'num_query_params': 0,
            'has_subdomain': 0, 'contains_numbers_domain': 0
        }

    def process_dataframe(self, df, url_column='url'):
        """Process entire dataframe of URLs"""
        print(f"Extracting features from {len(df)} URLs...")

        features_list = []
        failed_count = 0

        for idx, url in enumerate(df[url_column]):
            if idx % 1000 == 0 and idx > 0:
                print(f"  Processed {idx}/{len(df)} URLs ({idx/len(df)*100:.1f}%)")

            features = self.extract_all_features(url)
            if features is None:
                features = self._get_default_features()
                failed_count += 1

            features_list.append(features)

        features_df = pd.DataFrame(features_list)

        # Add target label if exists
        if 'label' in df.columns:
            features_df['label'] = df['label'].values

        print(f"\n✅ Feature extraction complete!")
        print(f"   Total features: {features_df.shape[1] - (1 if 'label' in features_df.columns else 0)}")
        print(f"   Failed extractions: {failed_count}")

        return features_df


def main():
    """Test feature extraction"""
    import os

    # Load data
    if os.path.exists('data/raw/url_dataset.csv'):
        df = pd.read_csv('data/raw/url_dataset.csv')
        print(f"Loaded {len(df)} URLs")
    else:
        print("❌ No dataset found. Run data_collector.py first!")
        return

    # Extract features
    extractor = URLFeatureExtractor()
    features_df = extractor.process_dataframe(df)

    # Save features
    os.makedirs('data/processed', exist_ok=True)
    features_df.to_csv('data/processed/url_features.csv', index=False)
    print(f"\n✅ Features saved to data/processed/url_features.csv")

    # Print summary
    print("\n" + "="*60)
    print("FEATURE SUMMARY")
    print("="*60)
    print(features_df.describe())

    # Show sample
    print("\n" + "="*60)
    print("SAMPLE FEATURES")
    print("="*60)
    print(features_df.head())

    return features_df


if __name__ == "__main__":
    df = main()
