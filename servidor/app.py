import json
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


BANCO = "/dados/mensageiro.db"

IDENTIDADES = {
    "CN=alice": "alice",
    "CN=bruno": "bruno",
    "CN=eva": "eva",
}

USUARIOS = set(IDENTIDADES.values())


def preparar_banco():
    Path("/dados").mkdir(exist_ok=True)

    with closing(sqlite3.connect(BANCO)) as banco:
        with banco:
            banco.execute("""
                CREATE TABLE IF NOT EXISTS chaves (
                    usuario TEXT PRIMARY KEY,
                    pacote TEXT NOT NULL
                )
            """)

            banco.execute("""
                CREATE TABLE IF NOT EXISTS mensagens (
                    numero INTEGER PRIMARY KEY AUTOINCREMENT,
                    destinatario TEXT NOT NULL,
                    envelope TEXT NOT NULL
                )
            """)


class Servidor(BaseHTTPRequestHandler):
    def responder(self, codigo, dados):
        conteudo = json.dumps(
            dados,
            ensure_ascii=False,
        ).encode("utf-8")

        self.send_response(codigo)
        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8",
        )
        self.send_header("Content-Length", str(len(conteudo)))
        self.end_headers()
        self.wfile.write(conteudo)

    def autenticar(self):
        verificacao = self.headers.get("X-Client-Verify")
        identidade = self.headers.get("X-Client-DN")
        serie = self.headers.get("X-Client-Serial")

        usuario = IDENTIDADES.get(identidade)

        if verificacao != "SUCCESS" or usuario is None or not serie:
            self.responder(
                403,
                {"erro": "Autenticacao por certificado obrigatoria"},
            )
            return None

        return usuario

    def ler_json(self):
        tamanho = int(self.headers.get("Content-Length", "0"))

        if tamanho <= 0 or tamanho > 262144:
            raise ValueError("Tamanho da requisicao invalido.")

        return json.loads(self.rfile.read(tamanho))

    def do_GET(self):
        if (
            self.path == "/saude"
            and self.client_address[0] in {"127.0.0.1", "::1"}
        ):
            self.responder(200, {"status": "ok"})
            return

        usuario = self.autenticar()

        if usuario is None:
            return

        if self.path == "/identidade":
            self.responder(
                200,
                {
                    "status": "ok",
                    "usuario": usuario,
                    "certificado_serial": self.headers.get(
                        "X-Client-Serial"
                    ),
                    "autenticacao": "mTLS",
                },
            )
            return

        if self.path == "/saude":
            self.responder(200, {"status": "ok", "usuario": usuario})
            return

        with closing(sqlite3.connect(BANCO)) as banco:
            if self.path == "/chaves":
                registros = banco.execute(
                    "SELECT usuario FROM chaves ORDER BY usuario"
                ).fetchall()

                self.responder(
                    200,
                    {"usuarios": [registro[0] for registro in registros]},
                )
                return

            if self.path.startswith("/chaves/"):
                procurado = self.path.removeprefix("/chaves/")

                registro = banco.execute(
                    "SELECT pacote FROM chaves WHERE usuario = ?",
                    (procurado,),
                ).fetchone()

                if registro is None:
                    self.responder(404, {"erro": "Chaves nao publicadas"})
                else:
                    self.responder(200, json.loads(registro[0]))
                return

            if self.path == "/mensagens":
                registros = banco.execute(
                    """
                    SELECT numero, envelope
                    FROM mensagens
                    WHERE destinatario = ?
                    ORDER BY numero
                    """,
                    (usuario,),
                ).fetchall()

                self.responder(
                    200,
                    {
                        "mensagens": [
                            {
                                "numero": numero,
                                "envelope": json.loads(envelope),
                            }
                            for numero, envelope in registros
                        ]
                    },
                )
                return

        self.responder(404, {"erro": "Rota nao encontrada"})

    def do_POST(self):
        usuario = self.autenticar()

        if usuario is None:
            return

        try:
            dados = self.ler_json()

            with closing(sqlite3.connect(BANCO)) as banco:
                with banco:
                    if self.path == "/chaves":
                        identidade = dados["dados"]["usuario"]

                        if identidade != usuario:
                            self.responder(
                                403,
                                {"erro": "Nao pode publicar por outro usuario"},
                            )
                            return

                        banco.execute(
                            """
                            INSERT INTO chaves (usuario, pacote)
                            VALUES (?, ?)
                            ON CONFLICT(usuario) DO UPDATE
                            SET pacote = excluded.pacote
                            """,
                            (usuario, json.dumps(dados)),
                        )

                        self.responder(200, {"status": "publicado"})
                        return

                    if self.path == "/mensagens":
                        cabecalho = dados["cabecalho"]

                        if cabecalho["de"] != usuario:
                            self.responder(
                                403,
                                {"erro": "Remetente diferente do certificado"},
                            )
                            return

                        destinatario = cabecalho["para"]

                        if destinatario not in USUARIOS:
                            raise ValueError("Destinatario invalido.")

                        if set(dados) != {
                            "cabecalho",
                            "nonce",
                            "cifrado",
                            "assinatura",
                        }:
                            raise ValueError("Formato do envelope invalido.")

                        banco.execute(
                            """
                            INSERT INTO mensagens (destinatario, envelope)
                            VALUES (?, ?)
                            """,
                            (destinatario, json.dumps(dados)),
                        )

                        self.responder(201, {"status": "armazenado"})
                        return

            self.responder(404, {"erro": "Rota nao encontrada"})

        except (ValueError, KeyError, TypeError):
            self.responder(400, {"erro": "Requisicao invalida"})


if __name__ == "__main__":
    preparar_banco()
    print("Servidor iniciado na porta 5000", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 5000), Servidor).serve_forever()