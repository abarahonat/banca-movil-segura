"""Protección en tiempo de ejecución de la API (comportamiento anómalo).

Si un mismo usuario acumula N denegaciones de autorización en una ventana de tiempo
(patrón típico de enumeración BOLA/IDOR), se bloquea temporalmente y se emite una alerta.
Es una defensa de la propia aplicación en ejecución, complementaria al WAF y al SIEM.
"""
import threading
import time
from collections import defaultdict, deque


class Guardia:
    def __init__(self, umbral: int, ventana: int, bloqueo: int):
        self.umbral, self.ventana, self.bloqueo = umbral, ventana, bloqueo
        self._denegaciones = defaultdict(deque)
        self._bloqueados: dict[str, float] = {}
        self._lock = threading.Lock()

    def bloqueado(self, usuario: str) -> bool:
        with self._lock:
            hasta = self._bloqueados.get(usuario)
            if hasta and hasta > time.monotonic():
                return True
            self._bloqueados.pop(usuario, None)
            return False

    def registrar_denegacion(self, usuario: str) -> bool:
        """Devuelve True si esta denegación activa el bloqueo."""
        ahora = time.monotonic()
        with self._lock:
            d = self._denegaciones[usuario]
            d.append(ahora)
            while d and d[0] < ahora - self.ventana:
                d.popleft()
            if len(d) >= self.umbral and usuario not in self._bloqueados:
                self._bloqueados[usuario] = ahora + self.bloqueo
                d.clear()
                return True
            return False
