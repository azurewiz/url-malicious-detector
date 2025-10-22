from fastapi.testclient import TestClient
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.main import app

client = TestClient(app)


def test_health_endpoint():
    """Test health endpoint"""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["model_loaded"] is True
    assert "version" in data


def test_predict_endpoint():
    """Test single URL prediction"""
    test_url = "http://suspicious-site.tk/verify-account"
    response = client.post("/predict", json={"url": test_url})
    assert response.status_code == 200
    data = response.json()
    assert "url" in data
    assert "is_malicious" in data
    assert "confidence" in data
    assert "risk_level" in data
    assert "risk_factors" in data
    assert data["url"] == test_url


def test_predict_batch_endpoint():
    """Test batch URL prediction"""
    test_urls = [
        "https://google.com",
        "http://paypa1.com/verify",
        "https://github.com"
    ]
    response = client.post("/predict/batch", json={"urls": test_urls})
    assert response.status_code == 200
    data = response.json()
    assert data["total_urls"] == len(test_urls)
    assert "malicious_count" in data
    assert "benign_count" in data
    assert len(data["predictions"]) == len(test_urls)
    for pred in data["predictions"]:
        assert "url" in pred
        assert "is_malicious" in pred
        assert "confidence" in pred
        assert "risk_level" in pred
        assert "risk_factors" in pred


def test_predict_invalid_url():
    """Test prediction with invalid URL"""
    response = client.post("/predict", json={"url": ""})
    assert response.status_code == 400


def test_predict_batch_empty():
    """Test batch prediction with empty list"""
    response = client.post("/predict/batch", json={"urls": []})
    assert response.status_code == 400


if __name__ == "__main__":
    # Run tests
    test_health_endpoint()
    test_predict_endpoint()
    test_predict_batch_endpoint()
    test_predict_invalid_url()
    test_predict_batch_empty()
    print("✅ All API tests passed!")
