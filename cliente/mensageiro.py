import argparse
import base64
import json
import os
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from getpass import getpass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.x509.oid import NameOID

from cofre import (
    USUARIOS,
    abrir_cofre,
    pasta_usuario,
    salvar_cofre,
)


PUBLICOS = Path("/publicos")
URL = "https://mensageiro.lab:8443"


def chave_em_pem(chave):
    # Este PEM existe apenas em memoria antes de entrar no cofre.
    return chave.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def registrar(usuario):
    os.umask(0o077)

    pasta = pasta_usuario(usuario)
    pasta.mkdir(parents=True, exist_ok=True)

    if (pasta / "cofre.bin").exists():
        raise ValueError(
            "Usuario ja registrado. Nada foi sobrescrito."
        )

    senha = getpass(f"Crie a senha de {usuario}: ")
    repeticao = getpass("Repita a senha: ")

    if len(senha) < 12:
        raise ValueError(
            "Use uma senha com pelo menos 12 caracteres."
        )

    if senha != repeticao:
        raise ValueError("As senhas nao conferem.")

    chave_tls = ec.generate_private_key(ec.SECP256R1())
    chave_assinatura = ed25519.Ed25519PrivateKey.generate()
    chave_troca = x25519.X25519PrivateKey.generate()

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([
                x509.NameAttribute(
                    NameOID.COMMON_NAME,
                    usuario,
                )
            ])
        )
        .add_extension(
            x509.BasicConstraints(
                ca=False,
                path_length=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName([
                x509.RFC822Name(
                    f"{usuario}@cerrado.example"
                )
            ]),
            critical=False,
        )
        .sign(
            chave_tls,
            hashes.SHA256(),
        )
    )

    dados = {
        "usuario": usuario,
        "tls": chave_em_pem(chave_tls),
        "ed25519": chave_em_pem(chave_assinatura),
        "x25519": chave_em_pem(chave_troca),
    }

    salvar_cofre(
        usuario,
        senha,
        dados,
    )

    (pasta / "pedido.csr.pem").write_bytes(
        csr.public_bytes(
            serialization.Encoding.PEM
        )
    )

    print(
        f"[OK] Tres pares de chaves gerados para {usuario}."
    )
    print(
        "[OK] Chaves privadas guardadas no cofre cifrado."
    )
    print(
        f"[OK] CSR salvo em {pasta / 'pedido.csr.pem'}."
    )
    print(
        "Proximo passo: enviar somente o CSR para a AC."
    )


def contexto_tls(usuario, dados):
    certificado = (
        PUBLICOS / "usuarios" / f"{usuario}.pem"
    )

    if not certificado.is_file():
        raise ValueError(
            "O certificado deste usuario ainda nao foi emitido."
        )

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
            str(certificado),
        ],
        capture_output=True,
        text=True,
    )

    if resultado.returncode != 0:
        raise ValueError(
            "Certificado do usuario invalido, expirado ou revogado."
        )

    cert = x509.load_pem_x509_certificate(
        certificado.read_bytes()
    )

    nomes = cert.subject.get_attributes_for_oid(
        NameOID.COMMON_NAME
    )

    if len(nomes) != 1 or nomes[0].value != usuario:
        raise ValueError(
            "Certificado pertence a outro usuario."
        )

    chave = serialization.load_pem_private_key(
        dados["tls"].encode("ascii"),
        password=None,
    )

    contexto = ssl.create_default_context(
        cafile=str(PUBLICOS / "raiz.pem")
    )

    contexto.minimum_version = ssl.TLSVersion.TLSv1_3
    contexto.maximum_version = ssl.TLSVersion.TLSv1_3

    # Verifica tambem a revogacao na cadeia do servidor.
    contexto.load_verify_locations(
        cafile=str(PUBLICOS / "lcrs.pem")
    )

    contexto.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN

    senha_temporaria = base64.urlsafe_b64encode(
        os.urandom(32)
    )

    # /dev/shm fica em memoria no conteiner.
    # Mesmo ali, a chave temporaria e escrita cifrada.
    with tempfile.TemporaryDirectory(
        dir="/dev/shm"
    ) as temporario:
        pasta = Path(temporario)

        chave_temporaria = pasta / "chave.pem"
        cadeia_temporaria = pasta / "cadeia.pem"

        chave_temporaria.write_bytes(
            chave.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(
                    senha_temporaria
                ),
            )
        )

        chave_temporaria.chmod(0o600)

        cadeia_temporaria.write_bytes(
            certificado.read_bytes()
            + (
                PUBLICOS / "intermediaria.pem"
            ).read_bytes()
        )

        contexto.load_cert_chain(
            certfile=str(cadeia_temporaria),
            keyfile=str(chave_temporaria),
            password=senha_temporaria,
        )

    return contexto


def testar(usuario):
    senha = getpass(f"Senha de {usuario}: ")

    dados = abrir_cofre(
        usuario,
        senha,
    )

    contexto = contexto_tls(
        usuario,
        dados,
    )

    with urllib.request.urlopen(
        URL + "/identidade",
        context=contexto,
        timeout=10,
    ) as resposta:
        resultado = json.load(resposta)

    if resultado.get("usuario") != usuario:
        raise ValueError(
            "O servidor retornou uma identidade inesperada."
        )

    print(
        f"[OK] Acesso mTLS permitido para {usuario}."
    )
    print(
        json.dumps(
            resultado,
            ensure_ascii=False,
            indent=2,
        )
    )


def testar_sem_certificado():
    contexto = ssl.create_default_context(
        cafile=str(PUBLICOS / "raiz.pem")
    )

    contexto.minimum_version = ssl.TLSVersion.TLSv1_3

    try:
        with urllib.request.urlopen(
            URL + "/identidade",
            context=contexto,
            timeout=10,
        ):
            pass

    except urllib.error.HTTPError as erro:
        if erro.code == 400:
            print(
                "[OK] Acesso sem certificado recusado "
                "pelo proxy: HTTP 400."
            )
            return

        raise ValueError(
            f"Falha inesperada: HTTP {erro.code}. "
            "Confira os logs."
        ) from erro

    raise ValueError(
        "FALHOU: o proxy aceitou acesso sem certificado."
    )


def main():
    parser = argparse.ArgumentParser()

    comandos = parser.add_subparsers(
        dest="comando",
        required=True,
    )

    registro = comandos.add_parser("registrar")
    registro.add_argument(
        "usuario",
        choices=sorted(USUARIOS),
    )

    teste = comandos.add_parser("testar")
    teste.add_argument(
        "usuario",
        choices=sorted(USUARIOS),
    )

    comandos.add_parser("sem-certificado")

    from ataques import CENARIOS

    ataque = comandos.add_parser("atacar")
    ataque.add_argument(
        "cenario",
        choices=CENARIOS,
    )

    publicacao = comandos.add_parser("publicar")
    publicacao.add_argument(
        "usuario",
        choices=sorted(USUARIOS),
    )

    envio = comandos.add_parser("enviar")
    envio.add_argument(
        "usuario",
        choices=sorted(USUARIOS),
    )
    envio.add_argument(
        "destinatario",
        choices=sorted(USUARIOS),
    )
    envio.add_argument("texto")

    recebimento = comandos.add_parser("receber")
    recebimento.add_argument(
        "usuario",
        choices=sorted(USUARIOS),
    )

    argumentos = parser.parse_args()

    try:
        if argumentos.comando == "registrar":
            registrar(argumentos.usuario)

        elif argumentos.comando == "testar":
            testar(argumentos.usuario)

        elif argumentos.comando == "sem-certificado":
            testar_sem_certificado()

        elif argumentos.comando == "atacar":
            from ataques import executar_cenario

            executar_cenario(
                argumentos.cenario
            )

        else:
            from mensagens import (
                enviar,
                publicar,
                receber,
            )

            usuario = argumentos.usuario
            senha = getpass(
                f"Senha de {usuario}: "
            )

            dados = abrir_cofre(
                usuario,
                senha,
            )

            contexto = contexto_tls(
                usuario,
                dados,
            )

            if argumentos.comando == "publicar":
                publicar(
                    usuario,
                    dados,
                    contexto,
                )

            elif argumentos.comando == "enviar":
                enviar(
                    usuario,
                    argumentos.destinatario,
                    argumentos.texto,
                    dados,
                    contexto,
                )

            elif argumentos.comando == "receber":
                receber(
                    usuario,
                    dados,
                    contexto,
                )

    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        urllib.error.URLError,
    ) as erro:
        raise SystemExit(
            f"[ERRO] {erro}"
        ) from None


if __name__ == "__main__":
    main()