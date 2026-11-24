from contextlib import asynccontextmanager

from fastapi import FastAPI
from pydantic import BaseModel, Field

from app.db import conexao, init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title="Notas", version="1.0.0", lifespan=lifespan)


class NotaEntrada(BaseModel):
    titulo: str = Field(min_length=1, max_length=200)
    corpo: str = Field(max_length=5000)


class Nota(NotaEntrada):
    id: int


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/notas", status_code=201)
def criar(n: NotaEntrada) -> dict:
    with conexao() as c:
        cur = c.execute("INSERT INTO notas (titulo, corpo) VALUES (?, ?)", (n.titulo, n.corpo))
        return {"id": cur.lastrowid}


@app.get("/notas")
def listar() -> list[Nota]:
    with conexao() as c:
        return [Nota(**dict(r)) for r in c.execute("SELECT id, titulo, corpo FROM notas")]


@app.get("/notas/busca")
def buscar(q: str) -> list[Nota]:
    with conexao() as c:
        # Consulta parametrizada: o valor de q vai como dado, nunca como parte do SQL.
        rows = c.execute("SELECT id, titulo, corpo FROM notas WHERE titulo LIKE ?", (f"%{q}%",))
        return [Nota(**dict(r)) for r in rows]
