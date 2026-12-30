"""Invoice API (FastAPI) after the fixes."""
from fastapi import Depends, FastAPI, Header, HTTPException

api = FastAPI()


def get_current_user(authorization: str = Header()):
    raise HTTPException(status_code=401)  # the sample has no user store


@api.get("/invoices/{invoice_id}")
def read_invoice(invoice_id: int, user=Depends(get_current_user)):
    return {"id": invoice_id}
