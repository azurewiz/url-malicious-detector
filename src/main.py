"""
FastAPI application for URL Malicious Detection
"""
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
from contextlib import asynccontextmanager

from .api.schemas import (
    URLRequest,
    URLBatchRequest,
    PredictionResponse,
    BatchPredictionResponse,
    HealthResponse
)
from .api.predictor import get_predictor

# Global predictor instance
predictor = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager"""
    global predictor
    # Startup
    try:
        predictor = get_predictor()
        print("✅ Predictor loaded successfully")
    except Exception as e:
        print(f"❌ Failed to load predictor: {e}")
        predictor = None

    yield

    # Shutdown
    pass

# Create FastAPI app
app = FastAPI(
    title="URL Malicious Detection API",
    description="API for detecting malicious URLs using machine learning",
    version="1.0.0",
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint"""
    return HealthResponse(
        status="healthy",
        model_loaded=predictor is not None,
        version="1.0.0"
    )

@app.post("/predict", response_model=PredictionResponse)
async def predict_url(request: URLRequest):
    """Predict if a single URL is malicious"""
    if predictor is None:
        raise HTTPException(status_code=503, detail="Model not loaded")

    try:
        result = predictor.predict(request.url)

        if 'error' in result:
            raise HTTPException(status_code=400, detail=result['error'])

        return PredictionResponse(
            url=request.url,
            is_malicious=result['is_malicious'],
            confidence=result['confidence'],
            risk_level=result['risk_level'],
            risk_factors=result['risk_factors']
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Prediction failed: {str(e)}")

@app.post("/predict/batch", response_model=BatchPredictionResponse)
async def predict_urls_batch(request: URLBatchRequest):
    """Predict maliciousness for multiple URLs"""
    if predictor is None:
        raise HTTPException(status_code=503, detail="Model not loaded")

    if not request.urls:
        raise HTTPException(status_code=400, detail="No URLs provided")

    try:
        predictions = []
        malicious_count = 0

        for url in request.urls:
            result = predictor.predict(url)

            if 'error' not in result:
                if result['is_malicious']:
                    malicious_count += 1

                predictions.append(PredictionResponse(
                    url=url,
                    is_malicious=result['is_malicious'],
                    confidence=result['confidence'],
                    risk_level=result['risk_level'],
                    risk_factors=result['risk_factors']
                ))
            else:
                # Handle error case
                predictions.append(PredictionResponse(
                    url=url,
                    is_malicious=False,
                    confidence=0.0,
                    risk_level="UNKNOWN",
                    risk_factors=[result['error']]
                ))

        return BatchPredictionResponse(
            total_urls=len(request.urls),
            malicious_count=malicious_count,
            benign_count=len(request.urls) - malicious_count,
            predictions=predictions
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Batch prediction failed: {str(e)}")

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8081,
        reload=True,
        log_level="info"
    )
