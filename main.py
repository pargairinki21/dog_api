from fastapi import FastAPI, HTTPException, Depends, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import firebase_admin
from firebase_admin import credentials, auth
import httpx
import hmac
import hashlib
import json
import os


app = FastAPI(
    title="Dog API Backend",
    description="Authenticated backend that fetches random dog images",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if not firebase_admin._apps:
    cred = credentials.ApplicationDefault()
    firebase_admin.initialize_app(cred, {
        "projectId": "new-frontend-dog",
    })

security = HTTPBearer()


async def verify_firebase_token(
    auth_credentials: HTTPAuthorizationCredentials = Depends(security)
):
    try:
        token = auth_credentials.credentials
        decoded_token = auth.verify_id_token(token)
        return decoded_token
    except auth.ExpiredIdTokenError:
        raise HTTPException(status_code=401, detail="Token expired")
    except auth.InvalidIdTokenError as e:
        raise HTTPException(status_code=401, detail=f"Invalid Firebase token: {str(e)}")
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Auth error: {str(e)}")


def verify_signature(payload: bytes, received_signature: str) -> bool:
    secret = os.getenv("ZWITCH_SIGNING_SECRET")
    if not secret:
        raise HTTPException(status_code=500, detail="ZWITCH_SIGNING_SECRET is not configured")

    try:
        parsed = json.loads(payload)

        # Try all 3 normalization approaches and log all of them
        # so you can see which one matches in Cloud Run logs

        # Approach 1: raw bytes as-is (Zwitch Python sample)
        sig1 = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()

        # Approach 2: compact JSON — no spaces (matches JS JSON.stringify with no extras)
        compact = json.dumps(parsed, separators=(",", ":")).encode("utf-8")
        sig2 = hmac.new(secret.encode(), compact, hashlib.sha256).hexdigest()

        # Approach 3: default Python json.dumps — spaces after colons and commas
        default = json.dumps(parsed).encode("utf-8")
        sig3 = hmac.new(secret.encode(), default, hashlib.sha256).hexdigest()

        print("Received  :", received_signature)
        print("Approach 1 (raw)    :", sig1)
        print("Approach 2 (compact):", sig2)
        print("Approach 3 (default):", sig3)

        return (
            hmac.compare_digest(sig1, received_signature) or
            hmac.compare_digest(sig2, received_signature) or
            hmac.compare_digest(sig3, received_signature)
        )

    except Exception as e:
        print("Signature error:", str(e))
        return False

@app.post("/webhook/zwitch")
async def zwitch_webhook(
    request: Request,
    x_zwitch_signature: str = Header(None)
):
    try:
        raw_body = await request.body()

        if not x_zwitch_signature:
            raise HTTPException(status_code=400, detail="Missing signature header")

        if not verify_signature(raw_body, x_zwitch_signature):
            raise HTTPException(status_code=400, detail="Invalid signature")

        payload = json.loads(raw_body)
        event_name = payload.get("name")
        data = payload.get("data", {}).get("object", {})

        print("Webhook received:", event_name)

        if event_name == "payments.created":
            print("Payment created:", data)
        elif event_name == "payments.updated":
            print("Payment updated:", data)
        elif event_name == "accounts.created":
            print("Account created:", data)
        elif event_name == "transfers.created":
            print("Transfer created:", data)
        elif event_name == "transfers.updated":
            print("Transfer updated:", data)
        else:
            print("Unhandled event:", event_name)

        return {"status": "received"}

    except HTTPException:
        raise
    except Exception as e:
        print("Webhook error:", str(e))
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/")
async def root():
    return {"message": "Dog API Backend is running 🐶"}


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/dog")
async def get_random_dog(user=Depends(verify_firebase_token)):
    async with httpx.AsyncClient() as client:
        response = await client.get("https://dog.ceo/api/breeds/image/random")
    data = response.json()
    return {
        "image_url": data["message"],
        "user_email": user.get("email"),
        "user_id": user.get("uid"),
        "status": "success"
    }


@app.get("/dog/breeds")
async def get_all_breeds(user=Depends(verify_firebase_token)):
    async with httpx.AsyncClient() as client:
        response = await client.get("https://dog.ceo/api/breeds/list/all")
    data = response.json()
    return {
        "breeds": data["message"],
        "user_email": user.get("email"),
        "status": "success"
    }