import json
import os
from datetime import datetime, timedelta, timezone
from getpass import getpass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


BASE_AC = Path("/dados")
DESTINO = Path("/dados_proxy")
PUBLICOS = Path("/publicos")


def main():
    os.umask(0o077)

    if any(DESTINO.iterdir()):
        raise SystemExit(
            "O volume do proxy ja possui arquivos. Nada foi sobrescrito."
        )

    senha_servidor = Path(
        "/run/secrets/servidor_senha"
    ).read_text(encoding="utf-8-sig").rstrip("\r\n")

    if (
        len(senha_servidor) < 12
        or not senha_servidor.isascii()
        or any(caractere.isspace() for caractere in senha_servidor)
    ):
        raise SystemExit(
            "A senha do servidor precisa ter pelo menos 12 caracteres, "
            "sem acentos, espacos ou quebras de linha internas."
        )

    senha_ac = getpass(
        "Digite a senha da AC intermediaria: "
    ).encode("utf-8")

    pasta_intermediaria = BASE_AC / "intermediaria"

    try:
        chave_ac = serialization.load_pem_private_key(
            (pasta_intermediaria / "intermediaria.key").read_bytes(),
            password=senha_ac,
        )
    except (ValueError, TypeError):
        raise SystemExit(
            "Nao foi possivel abrir a chave da intermediaria. "
            "Confira a senha."
        )

    certificado_ac = x509.load_pem_x509_certificate(
        (pasta_intermediaria / "intermediaria.pem").read_bytes()
    )

    publico_chave = chave_ac.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    publico_certificado = certificado_ac.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    if publico_chave != publico_certificado:
        raise SystemExit("A chave da AC nao corresponde ao certificado.")

    agora = datetime.now(timezone.utc)
    vencimento = agora + timedelta(days=90)

    if not (
        certificado_ac.not_valid_before_utc <= agora
        and vencimento <= certificado_ac.not_valid_after_utc
    ):
        raise SystemExit("A validade da intermediaria nao permite a emissao.")

    # A chave do servidor pode ser gerada na AC neste projeto.
    # Ela sera disponibilizada ao proxy por um volume separado.
    chave_servidor = ec.generate_private_key(ec.SECP256R1())

    nome = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "mensageiro.lab",
        )
    ])

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(nome)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("mensageiro.lab")
            ]),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .sign(chave_servidor, hashes.SHA256())
    )

    if not csr.is_signature_valid:
        raise SystemExit("CSR recusado: assinatura invalida.")

    restricoes = csr.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value

    if restricoes.ca:
        raise SystemExit("CSR recusado: solicitacao de CA:TRUE.")

    certificado = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(certificado_ac.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - timedelta(minutes=5))
        .not_valid_after(vencimento)
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("mensageiro.lab")
            ]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.SERVER_AUTH
            ]),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                chave_servidor.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                chave_ac.public_key()
            ),
            critical=False,
        )
        .sign(chave_ac, hashes.SHA256())
    )

    chave_cifrada = chave_servidor.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(
            senha_servidor.encode("utf-8")
        ),
    )

    pem_servidor = certificado.public_bytes(serialization.Encoding.PEM)
    pem_intermediaria = certificado_ac.public_bytes(
        serialization.Encoding.PEM
    )
    pem_raiz = (BASE_AC / "raiz" / "raiz.pem").read_bytes()

    (DESTINO / "servidor.key").write_bytes(chave_cifrada)
    (DESTINO / "servidor.key").chmod(0o600)

    (DESTINO / "servidor.csr.pem").write_bytes(
        csr.public_bytes(serialization.Encoding.PEM)
    )
    (DESTINO / "servidor.pem").write_bytes(pem_servidor)

    # O nginx apresenta primeiro o servidor, depois a intermediaria.
    (DESTINO / "servidor.fullchain.pem").write_bytes(
        pem_servidor + pem_intermediaria
    )

    arquivos_publicos = {
        "raiz.pem": pem_raiz,
        "intermediaria.pem": pem_intermediaria,
        "cadeia_ac.pem": pem_intermediaria + pem_raiz,
        "lcrs.pem": (
            (BASE_AC / "raiz" / "raiz.crl.pem").read_bytes()
            + (pasta_intermediaria / "intermediaria.crl.pem").read_bytes()
        ),
    }

    for nome_arquivo, conteudo in arquivos_publicos.items():
        caminho = PUBLICOS / nome_arquivo
        caminho.write_bytes(conteudo)
        caminho.chmod(0o644)

    # Guarda uma copia publica e os dados da emissao na AC.
    emitidos = BASE_AC / "emitidos"
    emitidos.mkdir(exist_ok=True)
    serie = format(certificado.serial_number, "x")

    (emitidos / f"{serie}.pem").write_bytes(pem_servidor)
    (emitidos / f"{serie}.json").write_text(
        json.dumps(
            {
                "serie": serie,
                "identidade": "mensageiro.lab",
                "tipo": "servidor",
                "emitido_em": agora.isoformat(),
                "vence_em": vencimento.isoformat(),
                "revogado": False,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print("[OK] CSR criado e assinatura verificada.")
    print("[OK] Certificado emitido para mensageiro.lab.")
    print("[OK] Finalidade serverAuth e validade de 90 dias.")
    print("[OK] Chave privada do servidor cifrada.")
    print("[OK] Cadeia e arquivos publicos disponibilizados.")
    print("[OK] Emissao registrada na AC.")


if __name__ == "__main__":
    main()