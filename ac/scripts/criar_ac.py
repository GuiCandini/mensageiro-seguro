import os
from datetime import datetime, timedelta, timezone
from getpass import getpass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


BASE = Path("/dados")
RAIZ = BASE / "raiz"
INTERMEDIARIA = BASE / "intermediaria"


def pedir_senha(nome):
    while True:
        senha = getpass(f"Crie a senha da {nome}: ")
        confirmacao = getpass("Repita a senha: ")

        if len(senha) < 12:
            print("Use pelo menos 12 caracteres.")
            continue

        if senha != confirmacao:
            print("As senhas nao conferem. Tente novamente.")
            continue

        return senha.encode("utf-8")


def salvar_chave(caminho, chave, senha):
    conteudo = chave.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(senha),
    )

    caminho.write_bytes(conteudo)
    caminho.chmod(0o600)


def salvar_certificado(caminho, certificado):
    caminho.write_bytes(
        certificado.public_bytes(serialization.Encoding.PEM)
    )


def nome_certificado(texto):
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, texto)
    ])


def validade_em_anos(inicio, anos):
    try:
        return inicio.replace(year=inicio.year + anos)
    except ValueError:
        # Ajuste para certificados criados em 29 de fevereiro.
        return inicio.replace(
            year=inicio.year + anos,
            month=2,
            day=28,
        )


def criar_certificado_ac(
    nome,
    chave,
    nome_emissor,
    chave_emissor,
    anos,
    limite,
):
    agora = datetime.now(timezone.utc)

    certificado = (
        x509.CertificateBuilder()
        .subject_name(nome)
        .issuer_name(nome_emissor)
        .public_key(chave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - timedelta(minutes=5))
        .not_valid_after(validade_em_anos(agora, anos))
        .add_extension(
            x509.BasicConstraints(
                ca=True,
                path_length=limite,
            ),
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
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                chave.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                chave_emissor.public_key()
            ),
            critical=False,
        )
        .sign(
            private_key=chave_emissor,
            algorithm=hashes.SHA384(),
        )
    )

    return certificado


def salvar_lcr_inicial(caminho, certificado, chave, dias):
    agora = datetime.now(timezone.utc)

    lcr = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(certificado.subject)
        .last_update(agora - timedelta(minutes=5))
        .next_update(agora + timedelta(days=dias))
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                chave.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.CRLNumber(1),
            critical=False,
        )
        .sign(
            private_key=chave,
            algorithm=hashes.SHA384(),
        )
    )

    caminho.write_bytes(
        lcr.public_bytes(serialization.Encoding.PEM)
    )


def main():
    # Novos arquivos ficam acessiveis apenas ao usuario do processo.
    os.umask(0o077)

    # Impede sobrescrever uma AC existente por engano.
    if RAIZ.exists() or INTERMEDIARIA.exists():
        raise SystemExit(
            "Ja existem dados da AC. Nada foi sobrescrito."
        )

    matricula = input("Digite sua matricula: ").strip()

    if not matricula:
        raise SystemExit("A matricula precisa ser preenchida.")

    texto_raiz = f"AC Raiz Mensageiro {matricula}"
    texto_intermediaria = f"AC Intermediaria Mensageiro {matricula}"

    if len(texto_intermediaria.encode("utf-8")) > 64:
        raise SystemExit("Matricula muito longa para o nome do certificado.")

    senha_raiz = pedir_senha("AC raiz")
    senha_intermediaria = pedir_senha("AC intermediaria")

    print("Gerando as chaves...")

    chave_raiz = ec.generate_private_key(ec.SECP384R1())
    chave_intermediaria = ec.generate_private_key(ec.SECP256R1())

    nome_raiz = nome_certificado(texto_raiz)
    nome_intermediaria = nome_certificado(texto_intermediaria)

    certificado_raiz = criar_certificado_ac(
        nome=nome_raiz,
        chave=chave_raiz,
        nome_emissor=nome_raiz,
        chave_emissor=chave_raiz,
        anos=10,
        limite=1,
    )

    certificado_intermediaria = criar_certificado_ac(
        nome=nome_intermediaria,
        chave=chave_intermediaria,
        nome_emissor=nome_raiz,
        chave_emissor=chave_raiz,
        anos=5,
        limite=0,
    )

    RAIZ.mkdir(parents=True)
    INTERMEDIARIA.mkdir(parents=True)

    salvar_chave(
        RAIZ / "raiz.key",
        chave_raiz,
        senha_raiz,
    )
    salvar_certificado(
        RAIZ / "raiz.pem",
        certificado_raiz,
    )

    salvar_chave(
        INTERMEDIARIA / "intermediaria.key",
        chave_intermediaria,
        senha_intermediaria,
    )
    salvar_certificado(
        INTERMEDIARIA / "intermediaria.pem",
        certificado_intermediaria,
    )

    # Listas inicialmente vazias: nenhum certificado foi revogado.
    salvar_lcr_inicial(
        RAIZ / "raiz.crl.pem",
        certificado_raiz,
        chave_raiz,
        dias=365,
    )
    salvar_lcr_inicial(
        INTERMEDIARIA / "intermediaria.crl.pem",
        certificado_intermediaria,
        chave_intermediaria,
        dias=30,
    )

    print("[OK] AC raiz criada: P-384, validade de 10 anos.")
    print("[OK] AC intermediaria criada: P-256, pathlen:0.")
    print("[OK] Chaves privadas protegidas por senha.")
    print("[OK] Listas iniciais de revogacao criadas.")
    print("[OK] Arquivos salvos no volume da AC.")


if __name__ == "__main__":
    main()