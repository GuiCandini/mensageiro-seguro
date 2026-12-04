import base64
import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

from cofre import USUARIOS, pasta_usuario


PUBLICOS = Path("/publicos")


def serializar(objeto):
    return json.dumps(
        objeto,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def b64(conteudo):
    return base64.b64encode(conteudo).decode("ascii")


def de_b64(texto, tamanho=None):
    conteudo = base64.b64decode(texto, validate=True)

    if tamanho is not None and len(conteudo) != tamanho:
        raise ValueError("Campo binario com tamanho incorreto.")

    return conteudo


def chave_privada(dados, nome):
    return serialization.load_pem_private_key(
        dados[nome].encode("ascii"),
        password=None,
    )


def chave_publica_raw(chave):
    return chave.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def abrir_estado(usuario):
    banco = sqlite3.connect(
        pasta_usuario(usuario) / "estado.db"
    )

    banco.execute("""
        CREATE TABLE IF NOT EXISTS contatos (
            usuario TEXT PRIMARY KEY,
            impressao TEXT NOT NULL
        )
    """)

    banco.execute("""
        CREATE TABLE IF NOT EXISTS recebidas (
            remetente TEXT NOT NULL,
            identificador TEXT NOT NULL,
            PRIMARY KEY (remetente, identificador)
        )
    """)

    banco.commit()
    return banco


def criar_pacote(usuario, dados):
    assinatura = chave_privada(dados, "ed25519")
    troca = chave_privada(dados, "x25519")
    identidade = chave_privada(dados, "tls")

    publicas = {
        "usuario": usuario,
        "ed25519": b64(chave_publica_raw(assinatura)),
        "x25519": b64(chave_publica_raw(troca)),
    }

    # A chave do certificado autentica as duas chaves de mensagem.
    vinculo = identidade.sign(
        serializar(publicas),
        ec.ECDSA(hashes.SHA256()),
    )

    conteudo = {
        **publicas,
        "certificado": (
            PUBLICOS / "usuarios" / f"{usuario}.pem"
        ).read_text(encoding="ascii"),
        "publicado_em": datetime.now(timezone.utc).isoformat(),
        "vinculo": b64(vinculo),
    }

    return {
        "dados": conteudo,
        "assinatura": b64(
            assinatura.sign(serializar(conteudo))
        ),
    }


def validar_pacote(pacote, esperado):
    dados = pacote["dados"]

    if dados["usuario"] != esperado or esperado not in USUARIOS:
        raise ValueError("Pacote pertence a outro usuario.")

    certificado_pem = dados["certificado"].encode("ascii")

    # Valida cadeia, validade, finalidade e revogacao.
    with tempfile.TemporaryDirectory(dir="/dev/shm") as temporario:
        caminho = Path(temporario) / "certificado.pem"
        caminho.write_bytes(certificado_pem)

        resultado = subprocess.run(
            [
                "openssl",
                "verify",
                "-CAfile",
                str(PUBLICOS / "raiz.pem"),
                "-untrusted",
                str(PUBLICOS / "intermediaria.pem"),
                "-CRLfile",
                str(PUBLICOS / "lcrs.pem"),
                "-crl_check_all",
                "-purpose",
                "sslclient",
                str(caminho),
            ],
            capture_output=True,
            text=True,
        )

        if resultado.returncode != 0:
            raise ValueError(
                "Certificado do contato invalido, expirado ou revogado."
            )

    certificado = x509.load_pem_x509_certificate(
        certificado_pem
    )

    nomes = certificado.subject.get_attributes_for_oid(
        NameOID.COMMON_NAME
    )

    if len(nomes) != 1 or nomes[0].value != esperado:
        raise ValueError("Identidade do certificado nao confere.")

    chave_certificado = certificado.public_key()

    if (
        not isinstance(
            chave_certificado,
            ec.EllipticCurvePublicKey,
        )
        or not isinstance(
            chave_certificado.curve,
            ec.SECP256R1,
        )
    ):
        raise ValueError("Chave do certificado nao e P-256.")

    publica_ed = de_b64(dados["ed25519"], 32)
    publica_x = de_b64(dados["x25519"], 32)

    publicas = {
        "usuario": esperado,
        "ed25519": dados["ed25519"],
        "x25519": dados["x25519"],
    }

    try:
        chave_certificado.verify(
            de_b64(dados["vinculo"]),
            serializar(publicas),
            ec.ECDSA(hashes.SHA256()),
        )

        ed25519.Ed25519PublicKey.from_public_bytes(
            publica_ed
        ).verify(
            de_b64(pacote["assinatura"], 64),
            serializar(dados),
        )

    except InvalidSignature:
        raise ValueError(
            "Assinatura ou vinculo do pacote invalido."
        ) from None

    return {
        "ed25519": ed25519.Ed25519PublicKey.from_public_bytes(
            publica_ed
        ),
        "x25519": x25519.X25519PublicKey.from_public_bytes(
            publica_x
        ),
        "impressao": hashlib.sha256(
            serializar(publicas)
        ).hexdigest(),
    }


def fixar_chaves(usuario_local, contato, impressao):
    with closing(abrir_estado(usuario_local)) as banco:
        registro = banco.execute(
            "SELECT impressao FROM contatos WHERE usuario = ?",
            (contato,),
        ).fetchone()

        if registro is not None and registro[0] != impressao:
            print(f"[ALERTA] As chaves de {contato} mudaram.")
            print("Impressao anterior:", registro[0])
            print("Nova impressao:    ", impressao)
            print(
                "Confirme a nova impressao com o contato "
                "por outro canal."
            )

            resposta = input(
                "Digite ACEITAR para autorizar a troca: "
            ).strip()

            if resposta != "ACEITAR":
                raise ValueError("Troca de chave nao autorizada.")

        with banco:
            banco.execute(
                """
                INSERT INTO contatos (usuario, impressao)
                VALUES (?, ?)
                ON CONFLICT(usuario) DO UPDATE
                SET impressao = excluded.impressao
                """,
                (contato, impressao),
            )

        if registro is None:
            print(
                f"[OK] Chaves de {contato} fixadas "
                "na primeira utilizacao."
            )


def derivar(segredo, sal, remetente, destinatario):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=sal,
        info=(
            f"mensageiro-v1|{remetente}|{destinatario}"
        ).encode("utf-8"),
    ).derive(segredo)


def material_assinatura(cabecalho, nonce, cifrado):
    aad = serializar(cabecalho)

    # O prefixo delimita o tamanho do cabecalho na assinatura.
    return len(aad).to_bytes(4, "big") + aad + nonce + cifrado


def cifrar(usuario, destinatario, texto, dados, contato):
    efemera = x25519.X25519PrivateKey.generate()
    sal = os.urandom(16)
    nonce = os.urandom(12)

    cabecalho = {
        "versao": 1,
        "de": usuario,
        "para": destinatario,
        "id": b64(os.urandom(16)),
        "momento": datetime.now(timezone.utc).isoformat(),
        "efemera_pub": b64(chave_publica_raw(efemera)),
        "sal": b64(sal),
    }

    segredo = efemera.exchange(contato["x25519"])

    chave = derivar(
        segredo,
        sal,
        usuario,
        destinatario,
    )

    cifrado = AESGCM(chave).encrypt(
        nonce,
        texto.encode("utf-8"),
        serializar(cabecalho),
    )

    assinatura = chave_privada(
        dados,
        "ed25519",
    ).sign(
        material_assinatura(cabecalho, nonce, cifrado)
    )

    del chave, segredo, efemera

    return {
        "cabecalho": cabecalho,
        "nonce": b64(nonce),
        "cifrado": b64(cifrado),
        "assinatura": b64(assinatura),
    }


def decifrar(usuario, envelope, dados, contato):
    cabecalho = envelope["cabecalho"]

    if cabecalho["para"] != usuario:
        raise ValueError("Destinatario nao confere.")

    if (
        type(cabecalho["versao"]) is not int
        or cabecalho["versao"] != 1
        or cabecalho["de"] not in USUARIOS
    ):
        raise ValueError("Cabecalho invalido.")

    de_b64(cabecalho["id"], 16)

    nonce = de_b64(envelope["nonce"], 12)
    cifrado = de_b64(envelope["cifrado"])

    if len(cifrado) < 16:
        raise ValueError("Cifrado invalido.")

    try:
        contato["ed25519"].verify(
            de_b64(envelope["assinatura"], 64),
            material_assinatura(
                cabecalho,
                nonce,
                cifrado,
            ),
        )
    except InvalidSignature:
        raise ValueError("Assinatura invalida.") from None

    momento = datetime.fromisoformat(
        cabecalho["momento"]
    )

    if momento.tzinfo is None:
        raise ValueError("Horario sem fuso.")

    agora = datetime.now(timezone.utc)

    if not (
        agora - timedelta(days=7)
        <= momento
        <= agora + timedelta(minutes=5)
    ):
        raise ValueError("Mensagem fora da janela de tempo.")

    remetente = cabecalho["de"]
    identificador = cabecalho["id"]

    with closing(abrir_estado(usuario)) as banco:
        ja_recebida = banco.execute(
            """
            SELECT 1 FROM recebidas
            WHERE remetente = ? AND identificador = ?
            """,
            (remetente, identificador),
        ).fetchone()

        if ja_recebida:
            raise ValueError("Mensagem repetida.")

        publica_efemera = (
            x25519.X25519PublicKey.from_public_bytes(
                de_b64(cabecalho["efemera_pub"], 32)
            )
        )

        segredo = chave_privada(
            dados,
            "x25519",
        ).exchange(publica_efemera)

        chave = derivar(
            segredo,
            de_b64(cabecalho["sal"], 16),
            remetente,
            usuario,
        )

        try:
            texto = AESGCM(chave).decrypt(
                nonce,
                cifrado,
                serializar(cabecalho),
            ).decode("utf-8")

        except InvalidTag:
            raise ValueError(
                "Falha de integridade AES-GCM."
            ) from None

        finally:
            del chave, segredo

        try:
            with banco:
                banco.execute(
                    """
                    INSERT INTO recebidas (remetente, identificador)
                    VALUES (?, ?)
                    """,
                    (remetente, identificador),
                )

        except sqlite3.IntegrityError:
            raise ValueError("Mensagem repetida.") from None

    return texto


def validar_contato(usuario_local, contato, pacote):
    dados = pacote["dados"]

    publicas = {
        "usuario": dados["usuario"],
        "ed25519": dados["ed25519"],
        "x25519": dados["x25519"],
    }

    impressao_recebida = hashlib.sha256(
        serializar(publicas)
    ).hexdigest()

    with closing(abrir_estado(usuario_local)) as banco:
        anterior = banco.execute(
            "SELECT impressao FROM contatos WHERE usuario = ?",
            (contato,),
        ).fetchone()

    if anterior is not None and anterior[0] != impressao_recebida:
        print(
            f"[ALERTA] O servidor apresentou chaves diferentes "
            f"para {contato}."
        )

    # O alerta nao autoriza nem salva as chaves recebidas.
    # Primeiro, o pacote precisa passar por todas as verificacoes.
    resultado = validar_pacote(pacote, contato)

    # Um pacote valido com chaves novas exige confirmacao explicita.
    fixar_chaves(
        usuario_local,
        contato,
        resultado["impressao"],
    )

    return resultado