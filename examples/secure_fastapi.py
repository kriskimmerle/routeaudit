"""Example FastAPI app with good security practices."""

import os
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

# Good: Explicit CORS origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://myapp.com", "https://admin.myapp.com"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


async def get_current_user(token: str = Depends()):
    """Auth dependency."""
    if not token:
        raise HTTPException(status_code=401)
    return {"id": 1, "name": "admin"}


@app.get("/")
async def root():
    return {"message": "Hello"}


# Good: Admin route with auth
@app.get("/admin/dashboard")
async def admin_dashboard(user=Depends(get_current_user)):
    return {"stats": "ok"}


# Good: Delete with auth
@app.delete("/api/users/{user_id}")
async def delete_user(user_id: int, user=Depends(get_current_user)):
    return {"deleted": user_id}


# Good: No debug mode, proper config
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
