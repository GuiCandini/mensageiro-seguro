import copy
import json
import os
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from getpass import getpass
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from cofre import abrir_cofre
from cripto import (
    b64,
    chave_privada,
    de_b64,
    decifrar,
    derivar,
    material_assinatura,
    serializar,
    validar_contato,
    validar_pacote,
)


URL = "https://mensageiro.lab:8443"
PUBLICOS = Path("/publicos")

CENARIOS = [
    "sem-certificado",
    "ac-falsa",
    "publicar-como-bruno",
    "ler-servidor",
    "adulterar",
    "redirecionar",
    "repetir",
    "falsificar",
    "trocar-chave",
    "revogado",
]


def desbloquear(usuario):
    senha = getpass(f"Senha de {usuario}: ")
    return abrir_cofre(usuario, senha)


def carregar_amostra():
    caminho = Path("/tmp/amostra_ataques.json")

    if not caminho.is_file():
        raise ValueError("Exporte e copie a amostra dos ataques primeiro.")

    amostra = json.loads(caminho.read_text(encoding="utf-8"))

    # A amostra original precisa ter certificado e assinatura validos.
    contato = validar_pacote(amostra["pacotes"]["alice"], "alice")
    envelope = amostra["envelope"]
    cabecalho = envelope["cabecalho"]

    if cabecalho["de"] != "alice" or cabecalho["para"] != "bruno":
        raise ValueError("Amostra nao corresponde a Alice enviando para Bruno.")

    contato["ed25519"].verify(
        de_b64(envelope["assinatura"], 64),
        material_assinatura(
            cabecalho,
            de_b64(envelope["nonce"], 12),
            de_b64(envelope["cifrado"]),
        ),
    )

    return amostra, contato


def contexto_basico():
    contexto = ssl.create_default_context(
        cafile=str(PUBLICOS / "raiz.pem")
    )
    contexto.minimum_version = ssl.TLSVersion.TLSv1_3
    contexto.maximum_version = ssl.TLSVersion.TLSv1_3
    return contexto


def contexto_com_identidade(chave, cadeia_pem):
    # Usado pelos testes para apresentar inclusive uma identidade
    # falsa ou revogada, deixando o proxy decidir se aceita.
    contexto = contexto_basico()
    senha = os.urandom(32).hex().encode("ascii")

    with tempfile.TemporaryDirectory(dir="/dev/shm") as temporario:
        pasta = Path(temporario)
        arquivo_chave = pasta / "chave.pem"
        arquivo_certificado = pasta / "certificado.pem"

        arquivo_chave.write_bytes(
            chave.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(senha),
            )
        )
        arquivo_chave.chmod(0o600)
        arquivo_certificado.write_bytes(cadeia_pem)

        contexto.load_cert_chain(
            str(arquivo_certificado),
            str(arquivo_chave),
            password=senha,
        )

    return contexto


def http(contexto, caminho, dados=None):
    requisicao = urllib.request.Request(
        URL + caminho,
        data=None if dados is None else serializar(dados),
        headers={"Content-Type": "application/json"},
        method="GET" if dados is None else "POST",
    )

    try:
        with urllib.request.urlopen(
            requisicao,
            context=contexto,
            timeout=10,
        ) as resposta:
            return resposta.status, resposta.read().decode("utf-8")
    except urllib.error.HTTPError as erro:
        return erro.code, erro.read().decode("utf-8")


def exigir_http(contexto, caminho, esperado, dados=None):
    codigo, corpo = http(contexto, caminho, dados)

    if codigo != esperado:
        raise ValueError(
            f"Resultado inesperado: HTTP {codigo}; esperado {esperado}."
        )

    return corpo


def exigir_recusa(operacao, motivo):
    try:
        operacao()
    except ValueError as erro:
        if motivo.lower() not in str(erro).lower():
            raise ValueError(
                f"Falhou por outro motivo: {erro}"
            ) from erro
        return str(erro)

    raise ValueError("FALHOU: a operacao maliciosa foi aceita.")


def contexto_legitimo(usuario, dados):
    from mensageiro import contexto_tls

    contexto = contexto_tls(usuario, dados)
    corpo = exigir_http(contexto, "/identidade", 200)

    if json.loads(corpo).get("usuario") != usuario:
        raise ValueError("Identidade de controle incorreta.")

    return contexto


def atacar_ac_falsa():
    agora = datetime.now(timezone.utc)

    chave_ac = ec.generate_private_key(ec.SECP256R1())
    chave_cliente = ec.generate_private_key(ec.SECP256R1())

    nome_ac = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "AC Falsa de Eva")
    ])

    certificado_ac = (
        x509.CertificateBuilder()
        .subject_name(nome_ac)
        .issuer_name(nome_ac)
        .public_key(chave_ac.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - timedelta(minutes=5))
        .not_valid_after(agora + timedelta(days=1))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(chave_ac, hashes.SHA256())
    )

    certificado_cliente = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "alice")
        ]))
        .issuer_name(nome_ac)
        .public_key(chave_cliente.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - timedelta(minutes=5))
        .not_valid_after(agora + timedelta(days=1))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .sign(chave_ac, hashes.SHA256())
    )

    cadeia = (
        certificado_cliente.public_bytes(serialization.Encoding.PEM)
        + certificado_ac.public_bytes(serialization.Encoding.PEM)
    )

    contexto = contexto_com_identidade(chave_cliente, cadeia)
    exigir_http(contexto, "/identidade", 400)

    return "certificado emitido por AC falsa recusado pelo proxy"


def executar_cenario(cenario):
    if cenario == "sem-certificado":
        exigir_http(contexto_basico(), "/identidade", 400)
        motivo = "cliente sem certificado recusado pelo proxy"

    elif cenario == "ac-falsa":
        motivo = atacar_ac_falsa()

    elif cenario == "publicar-como-bruno":
        from cripto import criar_pacote

        dados_eva = desbloquear("eva")
        contexto = contexto_legitimo("eva", dados_eva)

        pacote = criar_pacote("eva", dados_eva)
        pacote["dados"]["usuario"] = "bruno"

        exigir_http(contexto, "/chaves", 403, pacote)
        motivo = "API recusou Eva publicando como Bruno"

    elif cenario == "ler-servidor":
        amostra, _ = carregar_amostra()
        envelope = amostra["envelope"]
        dados_eva = desbloquear("eva")

        print("Envelope obtido do banco do servidor:")
        print(json.dumps(envelope, indent=2))

        cabecalho = envelope["cabecalho"]

        publica_efemera = x25519.X25519PublicKey.from_public_bytes(
            de_b64(cabecalho["efemera_pub"], 32)
        )

        segredo = chave_privada(dados_eva, "x25519").exchange(
            publica_efemera
        )

        chave = derivar(
            segredo,
            de_b64(cabecalho["sal"], 16),
            cabecalho["de"],
            cabecalho["para"],
        )

        try:
            AESGCM(chave).decrypt(
                de_b64(envelope["nonce"], 12),
                de_b64(envelope["cifrado"]),
                serializar(cabecalho),
            )
        except InvalidTag:
            motivo = "Eva obteve o envelope, mas sua chave nao o decifra"
        else:
            raise ValueError("FALHOU: Eva conseguiu decifrar a mensagem.")
        finally:
            del chave, segredo

    elif cenario in {
        "adulterar", "redirecionar", "repetir", "falsificar"
    }:
        amostra, contato = carregar_amostra()
        envelope = copy.deepcopy(amostra["envelope"])
        dados_bruno = desbloquear("bruno")

        if cenario == "adulterar":
            cifrado = bytearray(de_b64(envelope["cifrado"]))
            cifrado[0] ^= 1
            envelope["cifrado"] = b64(bytes(cifrado))
            esperado = "Assinatura invalida"

        elif cenario == "redirecionar":
            envelope["cabecalho"]["para"] = "eva"
            esperado = "Destinatario nao confere"

        elif cenario == "repetir":
            # O envelope da amostra precisa ter sido recebido no passo 2.
            esperado = "Mensagem repetida"

        else:
            dados_eva = desbloquear("eva")

            envelope["assinatura"] = b64(
                chave_privada(dados_eva, "ed25519").sign(
                    material_assinatura(
                        envelope["cabecalho"],
                        de_b64(envelope["nonce"], 12),
                        de_b64(envelope["cifrado"]),
                    )
                )
            )

            esperado = "Assinatura invalida"

        motivo = exigir_recusa(
            lambda: decifrar(
                "bruno",
                envelope,
                dados_bruno,
                contato,
            ),
            esperado,
        )

    elif cenario == "trocar-chave":
        amostra, _ = carregar_amostra()
        pacote_original = amostra["pacotes"]["bruno"]

        # Confirma a referencia legitima de Bruno no cliente de Alice.
        validar_contato("alice", "bruno", pacote_original)

        pacote_adulterado = copy.deepcopy(pacote_original)

        pacote_adulterado["dados"]["ed25519"] = (
            amostra["pacotes"]["eva"]["dados"]["ed25519"]
        )
        pacote_adulterado["dados"]["x25519"] = (
            amostra["pacotes"]["eva"]["dados"]["x25519"]
        )

        motivo = exigir_recusa(
            lambda: validar_contato(
                "alice",
                "bruno",
                pacote_adulterado,
            ),
            "Assinatura ou vinculo",
        )

    elif cenario == "revogado":
        dados_eva = desbloquear("eva")
        certificado = PUBLICOS / "usuarios" / "eva.pem"

        verificacao = subprocess.run(
            [
                "openssl", "verify",
                "-CAfile", str(PUBLICOS / "raiz.pem"),
                "-untrusted", str(PUBLICOS / "intermediaria.pem"),
                "-CRLfile", str(PUBLICOS / "lcrs.pem"),
                "-crl_check_all",
                str(certificado),
            ],
            capture_output=True,
            text=True,
        )

        diagnostico = (
            verificacao.stdout + verificacao.stderr
        ).lower()

        if (
            verificacao.returncode == 0
            or "certificate revoked" not in diagnostico
        ):
            raise ValueError(
                "O certificado de Eva ainda nao consta como revogado, "
                "ou houve outro erro de validacao."
            )

        cadeia = (
            certificado.read_bytes()
            + (PUBLICOS / "intermediaria.pem").read_bytes()
        )

        # Nao usa contexto_tls: esse helper bloquearia Eva localmente.
        # Aqui apresentamos o certificado para testar o proprio proxy.
        contexto = contexto_com_identidade(
            chave_privada(dados_eva, "tls"),
            cadeia,
        )

        exigir_http(contexto, "/identidade", 400)
        motivo = "certificado revogado apresentado e recusado pelo proxy"

    else:
        raise ValueError("Cenario desconhecido.")

    print(f"[ataque {cenario}] BLOQUEADO - {motivo}")