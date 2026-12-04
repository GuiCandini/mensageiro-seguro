import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from getpass import getpass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization


BASE = Path("/dados")
PUBLICOS = Path("/publicos")


def salvar_atomico(caminho, conteudo, modo=0o600):
    temporario = caminho.with_name(caminho.name + ".tmp")
    temporario.write_bytes(conteudo)
    temporario.chmod(modo)
    temporario.replace(caminho)


def revogar(serie_texto):
    os.umask(0o077)

    try:
        serie = int(serie_texto.replace(":", ""), 16)
    except ValueError:
        raise ValueError("Numero de serie hexadecimal invalido.")

    serie_hex = format(serie, "x")
    registro = BASE / "emitidos" / f"{serie_hex}.json"
    certificado_emitido = BASE / "emitidos" / f"{serie_hex}.pem"

    if not registro.is_file() or not certificado_emitido.is_file():
        raise ValueError("Numero de serie nao encontrado na base da AC.")

    dados = json.loads(registro.read_text(encoding="utf-8"))

    senha = getpass(
        "Senha da AC intermediaria: "
    ).encode("utf-8")

    pasta = BASE / "intermediaria"

    try:
        chave = serialization.load_pem_private_key(
            (pasta / "intermediaria.key").read_bytes(),
            password=senha,
        )
    except (ValueError, TypeError):
        raise ValueError("Nao foi possivel abrir a chave da intermediaria.")

    certificado_ac = x509.load_pem_x509_certificate(
        (pasta / "intermediaria.pem").read_bytes()
    )

    def publica_der(publica):
        return publica.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    if publica_der(chave.public_key()) != publica_der(
        certificado_ac.public_key()
    ):
        raise ValueError("Chave e certificado da AC nao correspondem.")

    emitido = x509.load_pem_x509_certificate(
        certificado_emitido.read_bytes()
    )
    emitido.verify_directly_issued_by(certificado_ac)

    if emitido.serial_number != serie:
        raise ValueError("Numero de serie nao corresponde ao certificado.")

    caminho_lcr = pasta / "intermediaria.crl.pem"

    anterior = x509.load_pem_x509_crl(caminho_lcr.read_bytes())

    if (
        anterior.issuer != certificado_ac.subject
        or not anterior.is_signature_valid(certificado_ac.public_key())
    ):
        raise ValueError("LCR anterior invalida.")

    numero = anterior.extensions.get_extension_for_class(
        x509.CRLNumber
    ).value.crl_number + 1

    agora = datetime.now(timezone.utc)

    if not (
        certificado_ac.not_valid_before_utc
        <= agora
        < certificado_ac.not_valid_after_utc
    ):
        raise ValueError("Certificado da intermediaria fora da validade.")

    revogados = {
        certificado.serial_number: certificado
        for certificado in anterior
    }

    if serie not in revogados:
        revogados[serie] = (
            x509.RevokedCertificateBuilder()
            .serial_number(serie)
            .revocation_date(agora)
            .add_extension(
                x509.CRLReason(x509.ReasonFlags.cessation_of_operation),
                critical=False,
            )
            .build()
        )

    construtor = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(certificado_ac.subject)
        .last_update(agora - timedelta(minutes=1))
        .next_update(
            min(
                agora + timedelta(days=30),
                certificado_ac.not_valid_after_utc,
            )
        )
        .add_extension(x509.CRLNumber(numero), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                chave.public_key()
            ),
            critical=False,
        )
    )

    for certificado in revogados.values():
        construtor = construtor.add_revoked_certificate(certificado)

    nova_lcr = construtor.sign(chave, hashes.SHA256())
    pem = nova_lcr.public_bytes(serialization.Encoding.PEM)

    dados["revogado"] = True
    dados.setdefault("revogado_em", agora.isoformat())

    salvar_atomico(caminho_lcr, pem)

    salvar_atomico(
        PUBLICOS / "lcrs.pem",
        (BASE / "raiz" / "raiz.crl.pem").read_bytes() + pem,
        modo=0o644,
    )

    salvar_atomico(
        registro,
        json.dumps(dados, indent=2).encode("utf-8"),
    )

    print(f"[OK] Certificado de {dados['identidade']} revogado.")
    print(f"[OK] Numero de serie: {serie_hex}")
    print(f"[OK] LCR atualizada. Numero da LCR: {numero}")
    print("[OK] Revogacoes anteriores preservadas.")
    print("Agora recarregue o nginx para aplicar a nova LCR.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("serie", help="Numero de serie hexadecimal")
    argumentos = parser.parse_args()

    try:
        revogar(argumentos.serie)
    except (ValueError, OSError) as erro:
        raise SystemExit(f"[ERRO] {erro}") from None


if __name__ == "__main__":
    main()