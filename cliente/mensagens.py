import json
import logging
import urllib.error
import urllib.request

from cofre import USUARIOS, pasta_usuario
from cripto import (
    cifrar,
    criar_pacote,
    decifrar,
    serializar,
    validar_contato,
    validar_pacote,
)


URL = "https://mensageiro.lab:8443"


def requisitar(contexto, caminho, metodo="GET", dados=None):
    corpo = None if dados is None else serializar(dados)

    requisicao = urllib.request.Request(
        URL + caminho,
        data=corpo,
        method=metodo,
        headers={"Content-Type": "application/json"},
    )

    try:
        with urllib.request.urlopen(
            requisicao,
            context=contexto,
            timeout=10,
        ) as resposta:
            return json.load(resposta)

    except urllib.error.HTTPError as erro:
        raise ValueError(
            f"Servidor recusou a operacao: HTTP {erro.code}."
        ) from erro


def obter_contato(usuario, procurado, contexto):
    if procurado not in USUARIOS:
        raise ValueError("Contato invalido.")

    pacote = requisitar(
        contexto,
        f"/chaves/{procurado}",
    )

    return validar_contato(
        usuario,
        procurado,
        pacote,
    )


def publicar(usuario, dados, contexto):
    pacote = criar_pacote(usuario, dados)

    # Verifica localmente o proprio pacote antes da publicacao.
    validar_pacote(pacote, usuario)

    requisitar(
        contexto,
        "/chaves",
        metodo="POST",
        dados=pacote,
    )

    print(f"[OK] Pacote publico de {usuario} publicado.")
    print("[OK] Nenhuma chave privada enviada ao servidor.")


def enviar(usuario, destinatario, texto, dados, contexto):
    if not texto or len(texto.encode("utf-8")) > 32768:
        raise ValueError(
            "Use uma mensagem de 1 a 32768 bytes."
        )

    contato = obter_contato(
        usuario,
        destinatario,
        contexto,
    )

    envelope = cifrar(
        usuario,
        destinatario,
        texto,
        dados,
        contato,
    )

    requisitar(
        contexto,
        "/mensagens",
        metodo="POST",
        dados=envelope,
    )

    print(
        f"[OK] Mensagem cifrada enviada "
        f"de {usuario} para {destinatario}."
    )
    print("Identificador:", envelope["cabecalho"]["id"])


def receber(usuario, dados, contexto):
    logging.basicConfig(
        filename=str(
            pasta_usuario(usuario) / "eventos.log"
        ),
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    resposta = requisitar(contexto, "/mensagens")
    mensagens = resposta["mensagens"]

    if not mensagens:
        print("Nenhuma mensagem na caixa de entrada.")
        return

    lidas = 0
    recusadas = 0

    for item in mensagens:
        numero = item.get("numero", "?")

        try:
            envelope = item["envelope"]
            cabecalho = envelope["cabecalho"]

            # Verifica o destinatario antes de buscar o remetente.
            if cabecalho["para"] != usuario:
                raise ValueError("Destinatario nao confere.")

            contato = obter_contato(
                usuario,
                cabecalho["de"],
                contexto,
            )

            texto = decifrar(
                usuario,
                envelope,
                dados,
                contato,
            )

            print(f"\nDe: {cabecalho['de']}")
            print(f"Mensagem: {texto}")
            print(
                "[OK] Assinatura, horario e integridade verificados."
            )

            lidas += 1
            logging.info(
                "Envelope %s aceito.",
                numero,
            )

        except (
            ValueError,
            KeyError,
            TypeError,
            OSError,
        ) as erro:
            print(
                f"[RECUSADA] Envelope {numero}: {erro}"
            )

            logging.exception(
                "Envelope %s recusado.",
                numero,
            )

            recusadas += 1

    print(
        f"\nResultado: {lidas} lida(s), "
        f"{recusadas} recusada(s)."
    )