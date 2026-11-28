from app.main import create_app as _create
from lab_vulnerable.router_vulnerable import router
from lab_vulnerable.transferencia_directa import router as transferencia_directa


def create_app():
    return _create(routers=(router, transferencia_directa))
