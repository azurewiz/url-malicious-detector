"""
URL Dataset Collection and Preparation
Complete implementation with real dataset loading
"""
import pandas as pd
import numpy as np
from urllib.parse import urlparse
import tldextract
import os


class URLDataCollector:
    """Collect and prepare URL dataset"""
    
    def __init__(self):
        self.malicious_patterns = [
            'phishing', 'malware', 'scam', 'fake', 'suspicious',
            'virus', 'trojan', 'hack', 'steal', 'spam'
        ]
    
    def load_dataset(self, filepath=None):
        """
        Load URL dataset from file or create sample
        
        For production, download real dataset from:
        - https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls
        """
        if filepath and os.path.exists(filepath):
            df = pd.read_csv(filepath)
            print(f"✅ Loaded {len(df)} URLs from {filepath}")
            
            # Standardize column names
            if 'type' in df.columns:
                df['label'] = (df['type'] == 'malicious').astype(int)
            elif 'label' not in df.columns:
                print("⚠️ No label column found, creating sample labels")
                df['label'] = np.random.randint(0, 2, size=len(df))
        else:
            print("📦 Creating sample dataset for demonstration...")
            df = self._create_sample_dataset()
        
        return df
    
    def _create_sample_dataset(self, n_samples=10000):
        """Create realistic sample dataset"""
        np.random.seed(42)
        
        # BENIGN URLs (50%)
        benign_domains = [
            'google.com', 'facebook.com', 'amazon.com', 'microsoft.com',
            'apple.com', 'linkedin.com', 'github.com', 'stackoverflow.com',
            'reddit.com', 'wikipedia.org', 'twitter.com', 'youtube.com',
            'netflix.com', 'instagram.com', 'medium.com', 'gmail.com',
            'dropbox.com', 'zoom.us', 'slack.com', 'trello.com'
        ]
        
        benign_paths = [
            '', '/about', '/products', '/services', '/contact', 
            '/blog', '/news', '/help', '/support', '/pricing',
            '/features', '/docs', '/api', '/download', '/login'
        ]
        
        benign_urls = []
        for _ in range(n_samples // 2):
            domain = np.random.choice(benign_domains)
            path = np.random.choice(benign_paths)
            protocol = 'https' if np.random.random() > 0.1 else 'http'
            url = f"{protocol}://{domain}{path}"
            benign_urls.append(url)
        
        # MALICIOUS URLs (50%)
        # Type 1: Typosquatting (misspelled domains)
        typosquatting = []
        typo_domains = [
            'paypa1.com', 'paypai.com', 'microosft.com', 'microsft.com',
            'g00gle.com', 'gooogle.com', 'amaz0n.com', 'amazom.com',
            'facebok.com', 'faceb00k.com', 'linkedim.com', 'linked1n.com'
        ]
        
        for _ in range(n_samples // 8):
            domain = np.random.choice(typo_domains)
            path = np.random.choice(['/login', '/verify', '/update', '/signin'])
            protocol = 'http' if np.random.random() > 0.3 else 'https'
            url = f"{protocol}://{domain}{path}"
            typosquatting.append(url)
        
        # Type 2: Suspicious domains with keywords
        phishing = []
        suspicious_domains = [
            'bank-security.com', 'verify-account.net', 'update-info.org',
            'secure-login.xyz', 'account-verify.tk', 'free-prize.ml',
            'urgent-update.ga', 'confirm-identity.cf', 'restore-access.gq',
            'security-alert.tk', 'account-suspended.ml'
        ]
        
        for _ in range(n_samples // 8):
            domain = np.random.choice(suspicious_domains)
            path = np.random.choice([
                '/verify', '/update', '/confirm', '/urgent', '/security',
                f'/id={np.random.randint(10000, 99999)}',
                f'/token={np.random.randint(10000, 99999)}'
            ])
            url = f"http://{domain}{path}"
            phishing.append(url)
        
        # Type 3: IP addresses instead of domains
        ip_based = []
        for _ in range(n_samples // 8):
            ip = f"{np.random.randint(1,255)}.{np.random.randint(1,255)}.{np.random.randint(1,255)}.{np.random.randint(1,255)}"
            path = np.random.choice(['/login', '/admin', '/verify', ''])
            url = f"http://{ip}{path}"
            ip_based.append(url)
        
        # Type 4: Long suspicious URLs
        long_urls = []
        for _ in range(n_samples // 8):
            domain = np.random.choice(suspicious_domains)
            # Create long query string
            params = '&'.join([f'p{i}={np.random.randint(1000,9999)}' for i in range(10)])
            url = f"http://{domain}/page?{params}"
            long_urls.append(url)
        
        # Combine all malicious URLs
        malicious_urls = typosquatting + phishing + ip_based + long_urls
        
        # Create DataFrame
        all_urls = benign_urls + malicious_urls
        labels = [0] * len(benign_urls) + [1] * len(malicious_urls)
        
        df = pd.DataFrame({
            'url': all_urls,
            'label': labels
        })
        
        # Shuffle
        df = df.sample(frac=1, random_state=42).reset_index(drop=True)
        
        print(f"✅ Created {len(df)} sample URLs")
        print(f"   Benign: {(df['label']==0).sum()}")
        print(f"   Malicious: {(df['label']==1).sum()}")
        
        return df
    
    def save_dataset(self, df, filename='url_dataset.csv'):
        """Save dataset to CSV"""
        os.makedirs('data/raw', exist_ok=True)
        filepath = f"data/raw/{filename}"
        df.to_csv(filepath, index=False)
        print(f"\n✅ Dataset saved to {filepath}")
        return filepath
    
    def get_dataset_stats(self, df):
        """Print dataset statistics"""
        print("\n" + "="*60)
        print("DATASET STATISTICS")
        print("="*60)
        print(f"Total URLs: {len(df)}")
        print(f"Benign URLs: {(df['label']==0).sum()} ({(df['label']==0).mean()*100:.1f}%)")
        print(f"Malicious URLs: {(df['label']==1).sum()} ({(df['label']==1).mean()*100:.1f}%)")
        print(f"\nSample benign URLs:")
        for url in df[df['label']==0]['url'].head(3):
            print(f"  ✅ {url}")
        print(f"\nSample malicious URLs:")
        for url in df[df['label']==1]['url'].head(3):
            print(f"  🚨 {url}")


def main():
    """Main execution"""
    collector = URLDataCollector()
    
    # Try to load real dataset, fallback to sample
    print("Attempting to load dataset...")
    
    # Check if real dataset exists
    real_dataset_path = 'data/raw/malicious_urls.csv'
    
    if os.path.exists(real_dataset_path):
        print(f"Found existing dataset: {real_dataset_path}")
        df = collector.load_dataset(real_dataset_path)
    else:
        print("No existing dataset found. Creating sample dataset...")
        df = collector.load_dataset()
    
    # Save if it's a new sample
    if not os.path.exists('data/raw/url_dataset.csv'):
        collector.save_dataset(df)
    
    # Show statistics
    collector.get_dataset_stats(df)
    
    return df


if __name__ == "__main__":
    df = main()