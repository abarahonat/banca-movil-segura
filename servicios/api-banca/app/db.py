"""Persistencia SQLite con datos ficticios. Consultas parametrizadas; montos en centavos (enteros)."""
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS clientes (
    id INTEGER PRIMARY KEY, usuario TEXT UNIQUE NOT NULL, nombre TEXT NOT NULL, dpi_mask TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cuentas (
    id INTEGER PRIMARY KEY, cliente_id INTEGER NOT NULL REFERENCES clientes(id),
    numero TEXT UNIQUE NOT NULL, tipo TEXT NOT NULL, saldo_centavos INTEGER NOT NULL CHECK (saldo_centavos >= 0));
CREATE TABLE IF NOT EXISTS movimientos (
    id INTEGER PRIMARY KEY, cuenta_id INTEGER NOT NULL REFERENCES cuentas(id),
    fecha TEXT NOT NULL, descripcion TEXT NOT NULL, monto_centavos INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS transferencias (
    id INTEGER PRIMARY KEY, cliente_id INTEGER NOT NULL, origen_id INTEGER NOT NULL, destino_numero TEXT NOT NULL,
    monto_centavos INTEGER NOT NULL, concepto TEXT NOT NULL, clave_idempotencia TEXT NOT NULL,
    fecha TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE (cliente_id, clave_idempotencia));
CREATE TABLE IF NOT EXISTS beneficiarios (
    id INTEGER PRIMARY KEY, cliente_id INTEGER NOT NULL REFERENCES clientes(id), cuenta_numero TEXT NOT NULL,
    alias TEXT NOT NULL, creado_en REAL NOT NULL, UNIQUE (cliente_id, cuenta_numero));
CREATE TABLE IF NOT EXISTS operaciones (
    id TEXT PRIMARY KEY, cliente_id INTEGER NOT NULL, origen_id INTEGER NOT NULL, destino_numero TEXT NOT NULL,
    monto_centavos INTEGER NOT NULL, concepto TEXT NOT NULL, huella TEXT NOT NULL, sid TEXT,
    clave_idempotencia TEXT NOT NULL, creada REAL NOT NULL, expira REAL NOT NULL,
    estado TEXT NOT NULL DEFAULT 'pendiente' CHECK (estado IN ('pendiente', 'confirmada', 'anulada', 'expirada')),
    transferencia_id INTEGER, UNIQUE (cliente_id, clave_idempotencia));
"""

CLIENTES = [("ana", "Ana Lucía Pérez", "**** ***** 0101"), ("bruno", "Bruno Estrada", "**** ***** 0202"),
            ("carla", "Carla Méndez", "**** ***** 0303")]
# Beneficiarios registrados hace tiempo (fuera del periodo de enfriamiento).
BENEFICIARIOS = [(1, "ATL-2002-0001", "Bruno Estrada", 0.0), (2, "ATL-1001-0001", "Ana Pérez", 0.0)]
CUENTAS = [(1, "ATL-1001-0001", "monetaria", 1_250_000), (1, "ATL-1001-0002", "ahorro", 4_800_000),
           (2, "ATL-2002-0001", "monetaria", 930_000), (3, "ATL-3003-0001", "monetaria", 15_000_000)]


def conectar(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(path, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def inicializar(path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = conectar(path)
    con.executescript(SCHEMA)
    if not con.execute("SELECT 1 FROM clientes").fetchone():
        con.executemany("INSERT INTO clientes (usuario, nombre, dpi_mask) VALUES (?, ?, ?)", CLIENTES)
        con.executemany("INSERT INTO cuentas (cliente_id, numero, tipo, saldo_centavos) VALUES (?, ?, ?, ?)", CUENTAS)
        movs = [(c, f"2026-11-{d:02d}", f"Movimiento {d} de la cuenta {c}", (-1) ** d * 1500 * d)
                for c in range(1, 5) for d in range(1, 121 // 4 + 1)]
        con.executemany("INSERT INTO movimientos (cuenta_id, fecha, descripcion, monto_centavos) VALUES (?, ?, ?, ?)", movs)
        con.executemany("INSERT INTO beneficiarios (cliente_id, cuenta_numero, alias, creado_en) VALUES (?, ?, ?, ?)", BENEFICIARIOS)
        con.commit()
    con.close()


def cliente_por_usuario(con, usuario: str):
    return con.execute("SELECT * FROM clientes WHERE usuario = ?", (usuario,)).fetchone()


def cuentas_de(con, cliente_id: int):
    return con.execute("SELECT * FROM cuentas WHERE cliente_id = ? ORDER BY id", (cliente_id,)).fetchall()


def cuenta(con, cuenta_id: int):
    return con.execute("SELECT * FROM cuentas WHERE id = ?", (cuenta_id,)).fetchone()


def cuenta_por_numero(con, numero: str):
    return con.execute("SELECT * FROM cuentas WHERE numero = ?", (numero,)).fetchone()


def movimientos(con, cuenta_id: int, pagina: int, tamano: int):
    return con.execute("SELECT id, fecha, descripcion, monto_centavos FROM movimientos WHERE cuenta_id = ? "
                       "ORDER BY id LIMIT ? OFFSET ?", (cuenta_id, tamano, (pagina - 1) * tamano)).fetchall()


def total_movimientos(con, cuenta_id: int) -> int:
    return con.execute("SELECT count(*) FROM movimientos WHERE cuenta_id = ?", (cuenta_id,)).fetchone()[0]


def transferido_hoy(con, cliente_id: int) -> int:
    return con.execute("SELECT coalesce(sum(monto_centavos), 0) FROM transferencias WHERE cliente_id = ? "
                       "AND date(fecha) = date('now')", (cliente_id,)).fetchone()[0]


def transferencia_por_clave(con, cliente_id: int, clave: str):
    return con.execute("SELECT * FROM transferencias WHERE cliente_id = ? AND clave_idempotencia = ?", (cliente_id, clave)).fetchone()


def ejecutar_transferencia(con, cliente_id, origen, destino, monto_centavos, concepto, clave) -> int:
    """Débito y crédito en una sola transacción; el saldo se valida dentro de la misma sentencia."""
    with con:
        cur = con.execute("UPDATE cuentas SET saldo_centavos = saldo_centavos - ? WHERE id = ? AND saldo_centavos >= ?",
                          (monto_centavos, origen["id"], monto_centavos))
        if cur.rowcount != 1:
            raise ValueError("saldo_insuficiente")
        con.execute("UPDATE cuentas SET saldo_centavos = saldo_centavos + ? WHERE id = ?", (monto_centavos, destino["id"]))
        tid = con.execute("INSERT INTO transferencias (cliente_id, origen_id, destino_numero, monto_centavos, concepto, "
                          "clave_idempotencia) VALUES (?, ?, ?, ?, ?, ?)",
                          (cliente_id, origen["id"], destino["numero"], monto_centavos, concepto, clave)).lastrowid
        con.execute("INSERT INTO movimientos (cuenta_id, fecha, descripcion, monto_centavos) VALUES (?, date('now'), ?, ?)",
                    (origen["id"], f"Transferencia a {destino['numero'][-4:]}", -monto_centavos))
        con.execute("INSERT INTO movimientos (cuenta_id, fecha, descripcion, monto_centavos) VALUES (?, date('now'), ?, ?)",
                    (destino["id"], f"Transferencia de {origen['numero'][-4:]}", monto_centavos))
    return tid


def clientes(con):
    return con.execute("SELECT id, usuario, nombre, dpi_mask FROM clientes ORDER BY id").fetchall()


# ---- Beneficiarios ----
def beneficiarios_de(con, cliente_id: int):
    return con.execute("SELECT * FROM beneficiarios WHERE cliente_id = ? ORDER BY id", (cliente_id,)).fetchall()


def beneficiario(con, cliente_id: int, numero: str):
    return con.execute("SELECT * FROM beneficiarios WHERE cliente_id = ? AND cuenta_numero = ?", (cliente_id, numero)).fetchone()


def registrar_beneficiario(con, cliente_id: int, numero: str, alias: str, ahora: float) -> int:
    with con:
        return con.execute("INSERT INTO beneficiarios (cliente_id, cuenta_numero, alias, creado_en) VALUES (?, ?, ?, ?)",
                           (cliente_id, numero, alias, ahora)).lastrowid


# ---- Operaciones preparadas (segunda confirmación) ----
def crear_operacion(con, **c) -> None:
    with con:
        con.execute("INSERT INTO operaciones (id, cliente_id, origen_id, destino_numero, monto_centavos, concepto, huella, sid, "
                    "clave_idempotencia, creada, expira) VALUES (:id, :cliente_id, :origen_id, :destino_numero, :monto_centavos, "
                    ":concepto, :huella, :sid, :clave_idempotencia, :creada, :expira)", c)


def operacion(con, op_id: str):
    return con.execute("SELECT * FROM operaciones WHERE id = ?", (op_id,)).fetchone()


def operacion_por_clave(con, cliente_id: int, clave: str):
    return con.execute("SELECT * FROM operaciones WHERE cliente_id = ? AND clave_idempotencia = ?", (cliente_id, clave)).fetchone()


def cambiar_estado(con, op_id: str, estado: str, transferencia_id: int | None = None) -> bool:
    """Transición atómica desde 'pendiente': evita que dos confirmaciones simultáneas ejecuten la misma operación."""
    with con:
        cur = con.execute("UPDATE operaciones SET estado = ?, transferencia_id = ? WHERE id = ? AND estado = 'pendiente'",
                          (estado, transferencia_id, op_id))
    return cur.rowcount == 1


def cambiar_estado_forzado(con, op_id: str, estado: str) -> None:
    with con:
        con.execute("UPDATE operaciones SET estado = ? WHERE id = ?", (estado, op_id))
