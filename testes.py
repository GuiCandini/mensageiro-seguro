import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path


RAIZ = Path(__file__).resolve().parent

# Executa os scripts existentes com respostas automaticas.
# As senhas entram por stdin, e nao pelos argumentos do processo.
EXECUTOR = """
import builtins
import getpass
import json
import runpy
import sys
from pathlib import Path

pedido = json.load(sys.stdin)
respostas = iter(pedido.get("respostas", []))

def responder(prompt=""):
    try:
        return next(respostas)
    except StopIteration:
        raise RuntimeError(
            "O teste nao forneceu uma resposta solicitada pelo script."
        )

getpass.getpass = responder
builtins.input = responder

caminho = pedido["arquivo"]
sys.path.insert(0, str(Path(caminho).parent))
sys.argv = [caminho] + pedido.get("argumentos", [])

runpy.run_path(caminho, run_name="__main__")
"""


class Testes:
    def __init__(self, matricula, temporario):
        self.matricula = matricula
        self.temporario = Path(temporario)

        self.projeto = "mensageiroteste" + uuid.uuid4().hex[:10]
        self.compose = self.temporario / "compose.json"

        self.resultados = []
        self.configurado = False

        self.senhas = {
            nome: secrets.token_urlsafe(24)
            for nome in [
                "raiz",
                "intermediaria",
                "servidor",
                "alice",
                "bruno",
                "eva",
            ]
        }

    def ocultar_segredos(self, texto):
        for senha in self.senhas.values():
            texto = texto.replace(senha, "[SEGREDO OCULTO]")
        return texto

    def executar(
        self,
        comando,
        entrada=None,
        esperado=0,
        contem=None,
        timeout=900,
    ):
        resultado = subprocess.run(
            comando,
            input=entrada,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=RAIZ,
            timeout=timeout,
        )

        saida = resultado.stdout + resultado.stderr

        if resultado.returncode != esperado:
            raise RuntimeError(
                f"Codigo de saida {resultado.returncode}; "
                f"esperado {esperado}.\n"
                + self.ocultar_segredos(saida[-8000:])
            )

        if contem is not None and contem not in saida:
            raise RuntimeError(
                f"Resultado esperado nao encontrado: {contem}\n"
                + self.ocultar_segredos(saida[-8000:])
            )

        return resultado.stdout

    def dc(self, *argumentos, **opcoes):
        return self.executar(
            [
                "docker",
                "compose",
                "-p",
                self.projeto,
                "-f",
                str(self.compose),
                *argumentos,
            ],
            **opcoes,
        )

    def script(
        self,
        servico,
        arquivo,
        argumentos=None,
        respostas=None,
        esperado=0,
        contem=None,
    ):
        pedido = {
            "arquivo": arquivo,
            "argumentos": argumentos or [],
            "respostas": respostas or [],
        }

        return self.dc(
            "exec",
            "-T",
            servico,
            "python",
            "-c",
            EXECUTOR,
            entrada=json.dumps(pedido),
            esperado=esperado,
            contem=contem,
        )

    def cliente(
        self,
        argumentos,
        respostas=None,
        esperado=0,
        contem=None,
    ):
        return self.script(
            "cliente",
            "/app/mensageiro.py",
            argumentos,
            respostas,
            esperado,
            contem,
        )

    def python_no_container(self, servico, codigo):
        return self.dc(
            "exec",
            "-T",
            servico,
            "python",
            "-c",
            codigo,
        )

    def passo(self, descricao, operacao):
        print(f"\n[TESTE] {descricao}", flush=True)
        inicio = time.monotonic()

        try:
            resultado = operacao()
        except Exception as erro:
            mensagem = self.ocultar_segredos(str(erro))

            self.resultados.append({
                "teste": descricao,
                "resultado": "FALHOU",
                "segundos": round(time.monotonic() - inicio, 2),
                "erro": mensagem,
            })

            print(f"FALHOU - {descricao}", flush=True)
            raise

        self.resultados.append({
            "teste": descricao,
            "resultado": "OK",
            "segundos": round(time.monotonic() - inicio, 2),
        })

        print(f"OK - {descricao}", flush=True)
        return resultado

    def configurar(self):
        # Le a configuracao real do projeto.
        bruto = self.executar([
            "docker",
            "compose",
            "-f",
            str(RAIZ / "docker-compose.yml"),
            "config",
            "--format",
            "json",
        ])

        configuracao = json.loads(bruto)
        configuracao.pop("name", None)

        # Impede reutilizar nomes explicitos de redes ou volumes.
        for categoria in ["volumes", "networks"]:
            for nome, definicao in configuracao.get(categoria, {}).items():
                if definicao.get("external"):
                    raise RuntimeError(
                        f"{categoria}: recurso externo nao permitido "
                        f"no ambiente de testes: {nome}"
                    )
                definicao.pop("name", None)

        for nome, servico in configuracao["services"].items():
            servico.pop("container_name", None)

            # Nenhuma porta do teste e publicada no Windows.
            servico.pop("ports", None)

            # Imagens construidas recebem nomes exclusivos.
            if "build" in servico:
                servico["image"] = f"{self.projeto}-{nome}"

        senha_servidor = self.temporario / "servidor_senha.txt"
        senha_servidor.write_text(
            self.senhas["servidor"],
            encoding="utf-8",
        )

        configuracao["secrets"]["servidor_senha"] = {
            "file": senha_servidor.as_posix()
        }

        self.compose.write_text(
            json.dumps(configuracao, indent=2),
            encoding="utf-8",
        )

        self.configurado = True

        self.dc("config", "--quiet")

    def iniciar_base(self):
        # O proxy so inicia depois da emissao do certificado.
        self.dc(
            "up",
            "-d",
            "--build",
            "--wait",
            "--wait-timeout",
            "120",
            "ac",
            "cliente",
            "servidor",
        )

    def criar_ac(self):
        self.script(
            "ac",
            "/app/scripts/criar_ac.py",
            respostas=[
                self.matricula,
                self.senhas["raiz"],
                self.senhas["raiz"],
                self.senhas["intermediaria"],
                self.senhas["intermediaria"],
            ],
            contem="[OK] AC intermediaria criada",
        )

    def emitir_servidor(self):
        self.script(
            "ac",
            "/app/scripts/emitir_servidor.py",
            respostas=[self.senhas["intermediaria"]],
            contem="[OK] Certificado emitido para mensageiro.lab.",
        )

    def registrar(self, usuario):
        self.cliente(
            ["registrar", usuario],
            respostas=[
                self.senhas[usuario],
                self.senhas[usuario],
            ],
            contem="[OK] Chaves privadas guardadas no cofre cifrado.",
        )

    def transferir(self, origem, destino, nome):
        arquivo = self.temporario / nome

        self.dc("cp", origem, str(arquivo))
        self.dc("cp", str(arquivo), destino)

    def emitir_usuario(self, usuario):
        self.transferir(
            f"cliente:/dados/{usuario}/pedido.csr.pem",
            f"ac:/tmp/{usuario}.csr.pem",
            f"{usuario}.csr.pem",
        )

        self.script(
            "ac",
            "/app/scripts/emitir_usuario.py",
            [usuario, f"/tmp/{usuario}.csr.pem"],
            [self.senhas["intermediaria"]],
            contem="[OK] Certificado emitido com finalidade clientAuth.",
        )

    def preparar_csrs_invalidos(self):
        codigo = """
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

original = x509.load_pem_x509_csr(
    Path("/dados/alice/pedido.csr.pem").read_bytes()
)

der = bytearray(original.public_bytes(serialization.Encoding.DER))
der[-1] ^= 1

adulterado = x509.load_der_x509_csr(bytes(der))
if adulterado.is_signature_valid:
    raise RuntimeError("A adulteracao do CSR nao invalidou a assinatura.")

Path("/tmp/csr_adulterado.pem").write_bytes(
    adulterado.public_bytes(serialization.Encoding.PEM)
)

chave = ec.generate_private_key(ec.SECP256R1())

csr_ca = (
    x509.CertificateSigningRequestBuilder()
    .subject_name(x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "alice")
    ]))
    .add_extension(
        x509.BasicConstraints(ca=True, path_length=0),
        critical=True,
    )
    .add_extension(
        x509.SubjectAlternativeName([
            x509.RFC822Name("alice@cerrado.example")
        ]),
        critical=False,
    )
    .sign(chave, hashes.SHA256())
)

Path("/tmp/csr_ca.pem").write_bytes(
    csr_ca.public_bytes(serialization.Encoding.PEM)
)
print("CSRs negativos preparados.")
"""
        self.python_no_container("cliente", codigo)

        for nome in ["csr_adulterado.pem", "csr_ca.pem"]:
            self.transferir(
                f"cliente:/tmp/{nome}",
                f"ac:/tmp/{nome}",
                nome,
            )

    def recusar_csr(self, arquivo, motivo):
        self.script(
            "ac",
            "/app/scripts/emitir_usuario.py",
            ["alice", f"/tmp/{arquivo}"],
            esperado=1,
            contem=motivo,
        )

    def iniciar_proxy(self):
        self.dc(
            "up",
            "-d",
            "--wait",
            "--wait-timeout",
            "120",
            "proxy",
        )
        self.dc("exec", "-T", "proxy", "nginx", "-t")

    def verificar_tls(self):
        codigo = """
import socket
import ssl

def contexto():
    return ssl.create_default_context(cafile="/publicos/raiz.pem")

ctx = contexto()

with socket.create_connection(("mensageiro.lab", 8443), timeout=5) as s:
    with ctx.wrap_socket(s, server_hostname="mensageiro.lab") as tls:
        if tls.version() != "TLSv1.3":
            raise RuntimeError("Nao negociou TLS 1.3.")

ctx = contexto()
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.maximum_version = ssl.TLSVersion.TLSv1_2

try:
    with socket.create_connection(("mensageiro.lab", 8443), timeout=5) as s:
        with ctx.wrap_socket(s, server_hostname="mensageiro.lab"):
            pass
except ssl.SSLError as erro:
    if "PROTOCOL_VERSION" not in str(erro).upper():
        raise
else:
    raise RuntimeError("Servidor aceitou TLS 1.2.")

print("TLS 1.3 aceito; TLS 1.2 recusado.")
"""
        self.python_no_container("cliente", codigo)

    def verificar_isolamento(self):
        identificador = self.dc(
            "ps", "-q", "servidor"
        ).strip()

        detalhes = json.loads(self.executar([
            "docker", "inspect", identificador
        ]))[0]

        portas = detalhes["NetworkSettings"].get("Ports") or {}

        if any(valor for valor in portas.values()):
            raise RuntimeError("Servidor possui porta publicada.")

        codigo = """
import socket

try:
    conexao = socket.create_connection(("servidor", 5000), timeout=3)
except OSError:
    print("Servidor inacessivel diretamente pelo cliente.")
else:
    conexao.close()
    raise RuntimeError("Cliente acessou o servidor sem passar pelo proxy.")
"""
        self.python_no_container("cliente", codigo)

    def acesso(self, usuario):
        self.cliente(
            ["testar", usuario],
            [self.senhas[usuario]],
            contem=f"[OK] Acesso mTLS permitido para {usuario}.",
        )

    def publicar(self, usuario):
        self.cliente(
            ["publicar", usuario],
            [self.senhas[usuario]],
            contem=f"[OK] Pacote publico de {usuario} publicado.",
        )

    def enviar(self, remetente, destinatario, texto):
        self.cliente(
            ["enviar", remetente, destinatario, texto],
            [self.senhas[remetente]],
            contem="[OK] Mensagem cifrada enviada",
        )

    def receber(self, usuario, esperado):
        self.cliente(
            ["receber", usuario],
            [self.senhas[usuario]],
            contem=esperado,
        )

    def verificar_cifrado(self, texto):
        codigo = """
import sqlite3
b = sqlite3.connect("/dados/mensageiro.db")
r = b.execute(
    "SELECT envelope FROM mensagens ORDER BY numero DESC LIMIT 1"
).fetchone()
if r is None:
    raise RuntimeError("Nenhum envelope armazenado.")
print(r[0])
b.close()
"""
        envelope = self.python_no_container("servidor", codigo)

        if texto in envelope:
            raise RuntimeError("Texto em claro encontrado no envelope.")

        dados = json.loads(envelope)

        if not dados.get("cifrado") or not dados.get("assinatura"):
            raise RuntimeError("Envelope incompleto.")

    def comparar_envelopes(self):
        codigo = """
import json
import sqlite3

b = sqlite3.connect("/dados/mensageiro.db")
linhas = b.execute(
    "SELECT envelope FROM mensagens ORDER BY numero DESC LIMIT 2"
).fetchall()
b.close()

if len(linhas) != 2:
    raise RuntimeError("Faltam envelopes para comparar.")

a, c = [json.loads(linha[0]) for linha in linhas]

comparacoes = [
    a["cabecalho"]["id"] != c["cabecalho"]["id"],
    a["cabecalho"]["efemera_pub"] != c["cabecalho"]["efemera_pub"],
    a["cabecalho"]["sal"] != c["cabecalho"]["sal"],
    a["nonce"] != c["nonce"],
    a["cifrado"] != c["cifrado"],
]

if not all(comparacoes):
    raise RuntimeError("Envelopes nao diferem nos campos esperados.")

print("IDs, chaves efemeras, sais, nonces e cifrados diferentes.")
"""
        self.python_no_container("servidor", codigo)

    def preparar_amostra(self):
        codigo = """
import json
import sqlite3
from pathlib import Path

b = sqlite3.connect("/dados/mensageiro.db")

pacotes = {
    usuario: json.loads(pacote)
    for usuario, pacote in b.execute(
        "SELECT usuario,pacote FROM chaves"
    )
}

envelopes = [
    json.loads(linha[0])
    for linha in b.execute(
        "SELECT envelope FROM mensagens ORDER BY numero DESC"
    )
]

envelope = next(
    item for item in envelopes
    if item["cabecalho"]["de"] == "alice"
    and item["cabecalho"]["para"] == "bruno"
)

Path("/dados/amostra_ataques.json").write_text(
    json.dumps({"pacotes": pacotes, "envelope": envelope}),
    encoding="utf-8",
)

b.close()
"""
        self.python_no_container("servidor", codigo)

        self.transferir(
            "servidor:/dados/amostra_ataques.json",
            "cliente:/tmp/amostra_ataques.json",
            "amostra_ataques.json",
        )

    def ataque(self, cenario):
        usuarios = {
            "sem-certificado": [],
            "ac-falsa": [],
            "publicar-como-bruno": ["eva"],
            "ler-servidor": ["eva"],
            "adulterar": ["bruno"],
            "redirecionar": ["bruno"],
            "repetir": ["bruno"],
            "falsificar": ["bruno", "eva"],
            "trocar-chave": [],
            "revogado": ["eva"],
        }

        respostas = [
            self.senhas[usuario]
            for usuario in usuarios[cenario]
        ]

        self.cliente(
            ["atacar", cenario],
            respostas,
            contem=f"[ataque {cenario}] BLOQUEADO",
        )

    def revogar_eva(self):
        saida = self.dc(
            "exec",
            "-T",
            "ac",
            "openssl",
            "x509",
            "-in",
            "/publicos/usuarios/eva.pem",
            "-noout",
            "-serial",
        ).strip()

        if not saida.startswith("serial="):
            raise RuntimeError("Nao foi possivel consultar a serie de Eva.")

        serie = saida.split("=", 1)[1]

        self.script(
            "ac",
            "/app/scripts/revogar.py",
            [serie],
            [self.senhas["intermediaria"]],
            contem="[OK] Certificado de eva revogado.",
        )

        self.dc("exec", "-T", "proxy", "nginx", "-t")

        # Reinicia apenas o proxy temporario para carregar a nova LCR
        # e encerrar eventuais conexoes antigas do teste.
        self.dc("restart", "proxy")
        self.dc(
            "up",
            "-d",
            "--wait",
            "--wait-timeout",
            "120",
            "proxy",
        )

    def executar_todos(self):
        self.passo(
            "Configuracao isolada do ambiente",
            self.configurar,
        )
        print(f"Projeto temporario: {self.projeto}", flush=True)

        self.passo(
            "Construir e iniciar AC, cliente e servidor",
            self.iniciar_base,
        )
        self.passo("Criar AC raiz e intermediaria", self.criar_ac)
        self.passo("Emitir certificado do servidor", self.emitir_servidor)

        for usuario in ["alice", "bruno", "eva"]:
            self.passo(
                f"Registrar {usuario} com cofre cifrado",
                lambda u=usuario: self.registrar(u),
            )

        self.passo(
            "Preparar CSRs invalidos",
            self.preparar_csrs_invalidos,
        )
        self.passo(
            "Recusar CSR com assinatura adulterada",
            lambda: self.recusar_csr(
                "csr_adulterado.pem",
                "CSR recusado: assinatura invalida.",
            ),
        )
        self.passo(
            "Recusar CSR solicitando CA:TRUE",
            lambda: self.recusar_csr(
                "csr_ca.pem",
                "CSR recusado: solicitacao de CA:TRUE.",
            ),
        )

        for usuario in ["alice", "bruno", "eva"]:
            self.passo(
                f"Emitir certificado de {usuario}",
                lambda u=usuario: self.emitir_usuario(u),
            )

        self.passo("Iniciar proxy com mTLS", self.iniciar_proxy)
        self.passo("TLS 1.3 e recusa de TLS 1.2", self.verificar_tls)
        self.passo("Isolamento da API", self.verificar_isolamento)

        for usuario in ["alice", "bruno", "eva"]:
            self.passo(
                f"Acesso mTLS de {usuario}",
                lambda u=usuario: self.acesso(u),
            )

        self.passo(
            "Recusar senha incorreta do cofre",
            lambda: self.cliente(
                ["testar", "alice"],
                ["senha-deliberadamente-incorreta"],
                esperado=1,
                contem="Nao foi possivel abrir o cofre.",
            ),
        )

        for usuario in ["alice", "bruno", "eva"]:
            self.passo(
                f"Publicar pacote de {usuario}",
                lambda u=usuario: self.publicar(u),
            )

        mensagem = "TESTE_CONFIDENCIAL_" + uuid.uuid4().hex

        self.passo(
            "Alice envia mensagem cifrada para Bruno",
            lambda: self.enviar("alice", "bruno", mensagem),
        )
        self.passo(
            "Servidor armazena envelope sem o texto em claro",
            lambda: self.verificar_cifrado(mensagem),
        )
        self.passo(
            "Bruno verifica e decifra a mensagem",
            lambda: self.receber("bruno", f"Mensagem: {mensagem}"),
        )
        self.passo(
            "Bruno responde para Alice",
            lambda: self.enviar("bruno", "alice", "Resposta de controle."),
        )
        self.passo(
            "Alice verifica e decifra a resposta",
            lambda: self.receber(
                "alice",
                "Mensagem: Resposta de controle.",
            ),
        )

        for numero in [1, 2]:
            self.passo(
                f"Enviar texto identico: envio {numero}",
                lambda: self.enviar(
                    "alice",
                    "bruno",
                    "Mesmo texto em duas mensagens.",
                ),
            )

        self.passo(
            "Mesmo texto produz envelopes diferentes",
            self.comparar_envelopes,
        )
        self.passo(
            "Bruno recebe as duas mensagens novas",
            lambda: self.receber("bruno", "Resultado: 2 lida(s)"),
        )

        self.passo(
            "Reiniciar cliente mantendo seus volumes",
            lambda: self.dc("restart", "cliente"),
        )
        self.passo(
            "Protecao contra replay persiste apos reiniciar",
            lambda: self.receber(
                "bruno",
                "Resultado: 0 lida(s), 3 recusada(s).",
            ),
        )
        self.passo(
            "Eva nao recebe mensagens de Bruno",
            lambda: self.receber(
                "eva",
                "Nenhuma mensagem na caixa de entrada.",
            ),
        )

        self.passo(
            "Preparar amostra real para os ataques",
            self.preparar_amostra,
        )

        for cenario in [
            "sem-certificado",
            "ac-falsa",
            "publicar-como-bruno",
            "ler-servidor",
            "adulterar",
            "redirecionar",
            "repetir",
            "falsificar",
            "trocar-chave",
        ]:
            self.passo(
                f"Ataque: {cenario}",
                lambda c=cenario: self.ataque(c),
            )

        self.passo(
            "Eva acessa antes da revogacao",
            lambda: self.acesso("eva"),
        )
        self.passo(
            "Revogar Eva e aplicar a nova LCR",
            self.revogar_eva,
        )
        self.passo(
            "Ataque: revogado",
            lambda: self.ataque("revogado"),
        )
        self.passo(
            "Cliente tambem recusa localmente Eva revogada",
            lambda: self.cliente(
                ["testar", "eva"],
                [self.senhas["eva"]],
                esperado=1,
                contem="Certificado do usuario invalido, expirado ou revogado.",
            ),
        )
        self.passo(
            "Alice continua acessando apos revogar Eva",
            lambda: self.acesso("alice"),
        )

    def limpar(self):
        if not self.configurado:
            return

        print("\nRemovendo somente o ambiente temporario...", flush=True)

        self.dc(
            "down",
            "--volumes",
            "--remove-orphans",
        )

    def salvar_relatorio(self, concluido):
        aprovados = sum(
            item["resultado"] == "OK"
            for item in self.resultados
        )

        relatorio = {
            "executado_em": datetime.now(timezone.utc).isoformat(),
            "projeto_temporario": self.projeto,
            "concluido": concluido,
            "aprovados": aprovados,
            "executados": len(self.resultados),
            "resultados": self.resultados,
        }

        destino = RAIZ / "relatorio_testes.json"
        destino.write_text(
            json.dumps(relatorio, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        print("\n========================================")
        print(f"APROVADOS: {aprovados}/{len(self.resultados)}")

        if concluido:
            print("TODOS OS TESTES FORAM APROVADOS.")
        else:
            print("EXECUCAO INTERROMPIDA. Confira o erro acima.")
            print("Os testes seguintes nao foram executados.")

        print("Relatorio: relatorio_testes.json")
        print("========================================")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--matricula",
        default="20191002801131",
    )
    argumentos = parser.parse_args()

    concluido = False

    with tempfile.TemporaryDirectory(
        prefix="mensageiro-testes-"
    ) as temporario:
        testes = Testes(
            argumentos.matricula,
            temporario,
        )

        try:
            testes.executar_todos()
            concluido = True

        except Exception as erro:
            print(
                "\n" + testes.ocultar_segredos(str(erro)),
                file=sys.stderr,
                flush=True,
            )

        finally:
            try:
                testes.limpar()
            except Exception as erro:
                concluido = False
                print(
                    "\nNao foi possivel concluir a limpeza: "
                    + testes.ocultar_segredos(str(erro)),
                    file=sys.stderr,
                )
                print(
                    "Projeto temporario: " + testes.projeto,
                    file=sys.stderr,
                )

            testes.salvar_relatorio(concluido)

    return 0 if concluido else 1


if __name__ == "__main__":
    raise SystemExit(main())