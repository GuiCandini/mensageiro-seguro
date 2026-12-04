import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


USUARIOS = {"alice", "bruno", "eva"}
MARCADOR = b"MSG1"


def pasta_usuario(usuario):
    if usuario not in USUARIOS:
        raise ValueError("Usuario invalido.")

    return Path("/dados") / usuario


def derivar_chave(senha, sal):
    return Scrypt(
        salt=sal,
        length=32,
        n=2**15,
        r=8,
        p=1,
    ).derive(senha.encode("utf-8"))


def salvar_cofre(usuario, senha, dados):
    pasta = pasta_usuario(usuario)
    pasta.mkdir(parents=True, exist_ok=True)

    destino = pasta / "cofre.bin"

    if destino.exists():
        raise ValueError("O usuario ja possui um cofre.")

    sal = os.urandom(16)
    nonce = os.urandom(12)
    chave = derivar_chave(senha, sal)

    texto = json.dumps(
        dados,
        separators=(",", ":"),
    ).encode("utf-8")

    cifrado = AESGCM(chave).encrypt(
        nonce,
        texto,
        usuario.encode("utf-8"),
    )

    # Formato: marcador + sal + nonce + conteudo cifrado.
    with destino.open("xb") as arquivo:
        arquivo.write(MARCADOR + sal + nonce + cifrado)

    destino.chmod(0o600)


def abrir_cofre(usuario, senha):
    try:
        conteudo = (pasta_usuario(usuario) / "cofre.bin").read_bytes()

        if len(conteudo) < 48 or conteudo[:4] != MARCADOR:
            raise ValueError("Formato invalido.")

        sal = conteudo[4:20]
        nonce = conteudo[20:32]
        cifrado = conteudo[32:]

        chave = derivar_chave(senha, sal)

        texto = AESGCM(chave).decrypt(
            nonce,
            cifrado,
            usuario.encode("utf-8"),
        )

        dados = json.loads(texto)

        if dados["usuario"] != usuario:
            raise ValueError("Identidade incorreta.")

        return dados

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        InvalidTag,
    ):
        raise ValueError(
            "Nao foi possivel abrir o cofre. "
            "Verifique o usuario e a senha."
        ) from None