import argparse
import shutil
import sys
import uuid
from pathlib import Path

from testes import Testes


RAIZ = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--matricula",
        default="20191002801131",
    )
    argumentos = parser.parse_args()

    # Usa uma pasta do projeto, em vez de AppData/Local/Temp.
    base = RAIZ / "dados" / "execucoes_teste"
    base.mkdir(parents=True, exist_ok=True)

    temporario = base / uuid.uuid4().hex

    # Cria com as permissoes herdadas da pasta do projeto.
    temporario.mkdir()

    testes = Testes(
        argumentos.matricula,
        str(temporario),
    )

    concluido = False
    limpeza_ok = False

    print(
        f"Pasta temporaria dos testes: {temporario}",
        flush=True,
    )

    try:
        testes.executar_todos()
        concluido = True

    except Exception as erro:
        print(
            "\n" + testes.ocultar_segredos(str(erro)),
            file=sys.stderr,
            flush=True,
        )

    finally:
        try:
            testes.limpar()
            limpeza_ok = True

        except Exception as erro:
            concluido = False

            print(
                "\nNao foi possivel concluir a limpeza: "
                + testes.ocultar_segredos(str(erro)),
                file=sys.stderr,
            )

            print(
                f"Projeto temporario: {testes.projeto}",
                file=sys.stderr,
            )

        # Remove apenas a pasta exclusiva desta execucao.
        # Se a limpeza Docker falhar, preserva a configuracao
        # para permitir identificar e remover os recursos depois.
        if limpeza_ok:
            try:
                shutil.rmtree(temporario)

            except OSError as erro:
                concluido = False

                print(
                    f"\nNao foi possivel remover {temporario}: {erro}",
                    file=sys.stderr,
                )
        else:
            print(
                f"Configuracao preservada em: {temporario}",
                file=sys.stderr,
            )

        testes.salvar_relatorio(concluido)

    return 0 if concluido else 1


if __name__ == "__main__":
    raise SystemExit(main())