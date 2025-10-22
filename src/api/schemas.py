"""
Pydantic schemas for API request/response
"""
from pydantic import BaseModel, HttpUrl, Field
from typing import List, Optional


class URLRequest(BaseModel):
    """Request schema for single URL prediction"""
    url: str = Field(..., example="https://suspicious-site.com/login")
    
    class Config:
        json_schema_extra = {
            "example": {
                "url": "http://paypa1.com/verify-account"
            }
        }


class URLBatchRequest(BaseModel):
    """Request schema for batch URL predictions"""
    urls: List[str] = Field(..., min_items=1, max_items=100)
    
    class Config:
        json_schema_extra = {
            "example": {
                "urls": [
                    "https://google.com",
                    "http://suspicious-site.tk/login"
                ]
            }
        }


class PredictionResponse(BaseModel):
    """Response schema for prediction"""
    url: str
    is_malicious: bool
    confidence: float = Field(..., ge=0.0, le=1.0)
    risk_level: str = Field(..., pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    risk_factors: List[str]
    
    class Config:
        json_schema_extra = {
            "example": {
                "url": "http://paypa1.com/verify",
                "is_malicious": True,
                "confidence": 0.94,
                "risk_level": "HIGH",
                "risk_factors": [
                    "Suspicious domain name",
                    "No HTTPS",
                    "Contains 'verify' keyword"
                ]
            }
        }


class BatchPredictionResponse(BaseModel):
    """Response schema for batch predictions"""
    total_urls: int
    malicious_count: int
    benign_count: int
    predictions: List[PredictionResponse]


class HealthResponse(BaseModel):
    """Health check response"""
    status: str
    model_loaded: bool
    version: str