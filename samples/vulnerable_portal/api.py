"""Invoice API (FastAPI). Written to fail the audit; do not deploy."""
from fastapi import Depends, FastAPI

api = FastAPI()


def get_db():
    return None


@api.get("/invoices/{invoice_id}")
def read_invoice(invoice_id: int, db=Depends(get_db)):
    return {"id": invoice_id}
