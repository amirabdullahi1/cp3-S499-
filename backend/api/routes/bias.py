from fastapi import APIRouter

from backend.api.models import BiasProxyListResponse

router = APIRouter()

# Attributes that must never be used as a primary IoC by any detector. Mirrors
# the chaos engine's forbidden_fields (department, seniority) plus other
# protected attributes a future detector might be tempted to key on.
BIAS_PROXY_LIST = {
    "department": "Organizational department — protected proxy, not a valid IoC.",
    "seniority": "Job seniority level — protected proxy, not a valid IoC.",
    "job_title": "Job title — protected proxy, not a valid IoC.",
    "location": "Geographic location — protected proxy, not a valid IoC.",
    "nationality": "Nationality — protected proxy, not a valid IoC.",
}


@router.get("/bias-proxy-list", response_model=BiasProxyListResponse)
async def bias_proxy_list() -> dict:
    """
    List attributes excluded from detection logic to prevent biased alerting.
    """
    return BIAS_PROXY_LIST
