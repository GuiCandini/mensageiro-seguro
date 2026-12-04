import argparse
import json
import secrets
import sys
from pathlib import Path

from testes import Testes


RAIZ = Path(__file__).resolve().parent


def gravar_json_novo(caminho, dados):
    # O modo "x" impede sobrescrever um arquivo existente.
    with caminho.open("x", encoding="utf-8") as arquivo:
        json.dump(
            dados,
            arquivo,
            ensure_ascii=False,
            indent=2,
        )


def existe(testes, servico, caminho):
    codigo = (
        "from pathlib import Path; "
        f"print(Path({caminho!r}).is_file())"
    )

    resultado = testes.python_no_container(
        servico,
        codigo,
    )

    return resultado.strip() == "True"


def iniciar_proxy(testes):
    # Recria o proxy para resolver novamente o endereco do servidor.
    testes.dc(
        "up",
        "-d",
        "--force-recreate",
        "--wait",
        "--wait-timeout",
        "120",
        "proxy",
    )

    testes.dc(
        "exec",
        "-T",
        "proxy",
        "nginx",
        "-t",
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--matricula",
        default="20191002801131",
    )
    argumentos = parser.parse_args()

    pasta_segredos = RAIZ / "secrets"
    pasta_segredos.mkdir(exist_ok=True)

    pasta_trabalho = RAIZ / "dados" / "inicializacao"
    pasta_trabalho.mkdir(parents=True, exist_ok=True)

    arquivo_senha_servidor = (
        pasta_segredos / "servidor_senha.txt"
    )

    arquivo_credenciais = (
        pasta_segredos / "inicializacao.json"
    )

    # Em uma copia nova do projeto, cria a senha do servidor.
    # Se o arquivo ja existe, mantem o conteudo.
    if not arquivo_senha_servidor.exists():
        with arquivo_senha_servidor.open(
            "x",
            encoding="utf-8",
        ) as arquivo:
            arquivo.write(secrets.token_urlsafe(24))

        print("[OK] Senha do servidor criada.")

    testes = Testes(
        argumentos.matricula,
        str(pasta_trabalho),
    )

    try:
        bruto = testes.executar([
            "docker",
            "compose",
            "-f",
            str(RAIZ / "docker-compose.yml"),
            "config",
            "--format",
            "json",
        ])

        configuracao = json.loads(bruto)

        # Usa o projeto normal, e nao um projeto temporario de testes.
        testes.projeto = configuracao["name"]
        testes.compose = RAIZ / "docker-compose.yml"

        print(
            f"Preparando o projeto: {testes.projeto}",
            flush=True,
        )

        print(
            "Construindo e iniciando AC, cliente e servidor...",
            flush=True,
        )

        testes.iniciar_base()

        raiz_existe = existe(
            testes,
            "ac",
            "/dados/raiz/raiz.pem",
        )

        intermediaria_existe = existe(
            testes,
            "ac",
            "/dados/intermediaria/intermediaria.pem",
        )

        servidor_existe = existe(
            testes,
            "ac",
            "/dados_proxy/servidor.pem",
        )

        cofres = {
            usuario: existe(
                testes,
                "cliente",
                f"/dados/{usuario}/cofre.bin",
            )
            for usuario in ["alice", "bruno", "eva"]
        }

        certificados = {
            usuario: existe(
                testes,
                "ac",
                f"/publicos/usuarios/{usuario}.pem",
            )
            for usuario in ["alice", "bruno", "eva"]
        }

        completo = (
            raiz_existe
            and intermediaria_existe
            and servidor_existe
            and all(cofres.values())
            and all(certificados.values())
        )

        if completo:
            print(
                "[OK] Certificados e usuarios ja existem."
            )
            print(
                "[OK] Chaves, senhas e revogacoes serao preservadas."
            )

            iniciar_proxy(testes)

            print("\nAMBIENTE EXISTENTE INICIADO.")
            print(
                "Continue usando as senhas que voce ja possui."
            )
            print(
                "Certificados revogados permanecem revogados."
            )
            return 0

        possui_dados = (
            raiz_existe
            or intermediaria_existe
            or servidor_existe
            or any(cofres.values())
            or any(certificados.values())
        )

        if (
            possui_dados
            and not arquivo_credenciais.exists()
        ):
            raise RuntimeError(
                "Foi encontrada uma preparacao manual incompleta. "
                "Nao vou substituir chaves nem inventar senhas "
                "para os dados existentes. "
                "Envie esta mensagem para verificarmos o estado."
            )

        if arquivo_credenciais.exists():
            credenciais = json.loads(
                arquivo_credenciais.read_text(
                    encoding="utf-8"
                )
            )

            testes.matricula = credenciais["matricula"]
            testes.senhas = credenciais["senhas"]

            print(
                "[OK] Retomando a inicializacao com "
                "as credenciais ja geradas."
            )

        else:
            testes.senhas["servidor"] = (
                arquivo_senha_servidor.read_text(
                    encoding="utf-8-sig"
                ).rstrip("\r\n")
            )

            credenciais = {
                "matricula": argumentos.matricula,
                "senhas": testes.senhas,
            }

            gravar_json_novo(
                arquivo_credenciais,
                credenciais,
            )

            print(
                "[OK] Credenciais locais de preparacao geradas."
            )

        if not raiz_existe and not intermediaria_existe:
            print("Criando as autoridades certificadoras...", flush=True)
            testes.criar_ac()

        elif not raiz_existe or not intermediaria_existe:
            raise RuntimeError(
                "A criacao das ACs esta incompleta. "
                "Os arquivos existentes foram preservados."
            )

        if not servidor_existe:
            print("Emitindo certificado do servidor...", flush=True)
            testes.emitir_servidor()

        for usuario in ["alice", "bruno", "eva"]:
            if not cofres[usuario]:
                print(
                    f"Registrando {usuario}...",
                    flush=True,
                )
                testes.registrar(usuario)

            if not certificados[usuario]:
                print(
                    f"Emitindo certificado de {usuario}...",
                    flush=True,
                )
                testes.emitir_usuario(usuario)

        print("Iniciando proxy com mTLS...", flush=True)
        iniciar_proxy(testes)

        for usuario in ["alice", "bruno", "eva"]:
            print(
                f"Validando acesso e publicando chaves de {usuario}...",
                flush=True,
            )
            testes.acesso(usuario)
            testes.publicar(usuario)

        print("\nINICIALIZACAO CONCLUIDA.")
        print("Alice, Bruno e Eva estao registrados.")
        print("Os pacotes publicos foram publicados.")
        print(
            "As senhas geradas estao em "
            "secrets/inicializacao.json."
        )
        print(
            "Esse arquivo e privado: nao publique "
            "e nao mostre suas senhas no video."
        )

        return 0

    except Exception as erro:
        print(
            "\n[ERRO] "
            + testes.ocultar_segredos(str(erro)),
            file=sys.stderr,
        )

        print(
            "Os dados existentes foram preservados. "
            "Nenhum volume foi apagado.",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())