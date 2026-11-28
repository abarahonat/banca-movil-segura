from app.main import create_app as _create
from app.routers import transferencias
from lab_vulnerable.router_vulnerable import router


def create_app():
    return _create(routers=(router, transferencias.router))
