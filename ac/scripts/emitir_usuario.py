import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from getpass import getpass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


BASE = Path("/dados")
PUBLICOS = Path("/publicos")
USUARIOS = {"alice", "bruno", "eva"}


def emitir(usuario, caminho_csr):
    os.umask(0o077)

    pasta_publica = PUBLICOS / "usuarios"
    pasta_publica.mkdir(exist_ok=True)
    pasta_publica.chmod(0o755)

    destino = pasta_publica / f"{usuario}.pem"

    if destino.exists():
        raise ValueError("Ja existe certificado para este usuario.")

    csr = x509.load_pem_x509_csr(Path(caminho_csr).read_bytes())

    if not csr.is_signature_valid:
        raise ValueError("CSR recusado: assinatura invalida.")

    nomes = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)

    if (
        len(csr.subject) != 1
        or len(nomes) != 1
        or nomes[0].value != usuario
    ):
        raise ValueError("CSR recusado: identidade diferente da autorizada.")

    chave_publica = csr.public_key()

    if (
        not isinstance(chave_publica, ec.EllipticCurvePublicKey)
        or not isinstance(chave_publica.curve, ec.SECP256R1)
    ):
        raise ValueError("CSR recusado: a chave precisa ser P-256.")

    try:
        restricoes = csr.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        san = csr.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except x509.ExtensionNotFound:
        raise ValueError("CSR recusado: extensoes obrigatorias ausentes.")

    if restricoes.ca:
        raise ValueError("CSR recusado: solicitacao de CA:TRUE.")

    if (
        len(san) != 1
        or san.get_values_for_type(x509.RFC822Name)
        != [f"{usuario}@cerrado.example"]
    ):
        raise ValueError("CSR recusado: e-mail diferente do autorizado.")

    permitidas = {
        x509.ExtensionOID.BASIC_CONSTRAINTS,
        x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
    }

    if any(extensao.oid not in permitidas for extensao in csr.extensions):
        raise ValueError("CSR recusado: extensao nao permitida.")

    pasta_ac = BASE / "intermediaria"
    senha = getpass("Senha da AC intermediaria: ").encode("utf-8")

    try:
        chave_ac = serialization.load_pem_private_key(
            (pasta_ac / "intermediaria.key").read_bytes(),
            password=senha,
        )
    except (ValueError, TypeError):
        raise ValueError("Nao foi possivel abrir a chave da intermediaria.")

    cert_ac = x509.load_pem_x509_certificate(
        (pasta_ac / "intermediaria.pem").read_bytes()
    )

    def publico_der(chave):
        return chave.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    if publico_der(chave_ac.public_key()) != publico_der(cert_ac.public_key()):
        raise ValueError("Chave da AC nao corresponde ao certificado.")

    agora = datetime.now(timezone.utc)
    vencimento = agora + timedelta(days=90)

    if not (
        cert_ac.not_valid_before_utc <= agora
        and vencimento <= cert_ac.not_valid_after_utc
    ):
        raise ValueError("Validade da intermediaria insuficiente.")

    certificado = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(cert_ac.subject)
        .public_key(chave_publica)
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - timedelta(minutes=5))
        .not_valid_after(vencimento)
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(san, critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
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
            x509.SubjectKeyIdentifier.from_public_key(chave_publica),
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

    pem = certificado.public_bytes(serialization.Encoding.PEM)
    serie = format(certificado.serial_number, "x")

    emitidos = BASE / "emitidos"
    emitidos.mkdir(exist_ok=True)

    (emitidos / f"{serie}.pem").write_bytes(pem)
    (emitidos / f"{serie}.json").write_text(
        json.dumps(
            {
                "serie": serie,
                "identidade": usuario,
                "tipo": "usuario",
                "emitido_em": agora.isoformat(),
                "vence_em": vencimento.isoformat(),
                "revogado": False,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    destino.write_bytes(pem)
    destino.chmod(0o644)

    print(f"[OK] CSR de {usuario} validado.")
    print("[OK] Certificado emitido com finalidade clientAuth.")
    print(f"[OK] Certificado publico salvo em {destino}.")
    print(f"[OK] Numero de serie: {serie}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("usuario", choices=sorted(USUARIOS))
    parser.add_argument("csr")
    argumentos = parser.parse_args()

    try:
        emitir(argumentos.usuario, argumentos.csr)
    except (ValueError, OSError) as erro:
        raise SystemExit(f"[ERRO] {erro}") from None


if __name__ == "__main__":
    main()